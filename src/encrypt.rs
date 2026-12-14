//! COSE_Encrypt: encryption with recipients (RFC 9052 §5.1).

use cbor2::Cbor;

use crate::{
    header::{decode_protected, validate_header_buckets, validate_layer},
    iana,
    recipient::{validate_decoded_recipients, validate_message_recipients},
    tag, util, EncryptionContext, Encryptor, Error, Header, Label, Recipient,
};

#[derive(Clone, Debug, PartialEq, Cbor)]
#[cbor(tag = 96, array)]
struct EncryptWire {
    #[serde(with = "serde_bytes")]
    protected: Vec<u8>,
    #[serde(deserialize_with = "crate::header::deserialize_checked")]
    unprotected: Header,
    #[serde(with = "serde_bytes")]
    ciphertext: Option<Vec<u8>>,
    recipients: Vec<Recipient>,
}

/// A COSE_Encrypt message (encryption with one or more recipients).
///
/// Reference: <https://datatracker.ietf.org/doc/html/rfc9052#name-enveloped-cose-structure>.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct EncryptMessage {
    /// Protected header parameters (e.g. `alg`).
    pub protected: Header,
    /// Unprotected header parameters (e.g. `iv`).
    pub unprotected: Header,
    /// The plaintext payload (set after a successful [`decrypt`](Self::decrypt)).
    pub payload: Option<Vec<u8>>,
    /// The recipients that can recover the content-encryption key.
    pub recipients: Vec<Recipient>,
    ciphertext: Vec<u8>,
    ciphertext_detached: bool,
    protected_raw: Vec<u8>,
    state: util::OperationState<util::PreparedEncryption>,
}

impl EncryptMessage {
    util::impl_aead_message_methods!(
        EncryptMessage,
        "EncryptMessage",
        "Encrypt",
        tag::ENCRYPT_PREFIX
    );

    /// Prepares this message for external encryption.
    pub fn prepare_encryption(
        &mut self,
        alg: Option<Label>,
        kid: Option<&[u8]>,
        nonce_size: usize,
        base_iv: Option<&[u8]>,
        external_aad: Option<&[u8]>,
    ) -> Result<EncryptionContext, Error> {
        let context = self.encryption_context(alg, kid, nonce_size, base_iv, external_aad)?;
        let inputs = util::PreparedEncryption::new(self.payload.as_deref(), &self.unprotected)?;
        self.state = util::OperationState::Awaiting(inputs);
        Ok(context)
    }

    fn encryption_context(
        &mut self,
        alg: Option<Label>,
        kid: Option<&[u8]>,
        nonce_size: usize,
        base_iv: Option<&[u8]>,
        external_aad: Option<&[u8]>,
    ) -> Result<EncryptionContext, Error> {
        validate_message_recipients(&self.recipients, "EncryptMessage")?;
        let context = util::prepare_aead_context(
            "Encrypt",
            "EncryptMessage::prepare_encryption",
            &mut self.protected,
            &mut self.unprotected,
            &self.payload,
            alg,
            kid,
            nonce_size,
            base_iv,
            external_aad,
            &mut self.protected_raw,
            &mut self.ciphertext,
            &mut self.ciphertext_detached,
        )?;
        self.state = util::OperationState::Prepared;
        Ok(context)
    }

    fn prepare_decryption_inner(
        &self,
        alg: Option<Label>,
        nonce_size: usize,
        base_iv: Option<&[u8]>,
        external_aad: Option<&[u8]>,
        understood_critical_headers: &[Label],
        recheck: bool,
    ) -> Result<EncryptionContext, Error> {
        self.state
            .require_complete("EncryptMessage must be decoded before decrypting")?;
        if recheck {
            validate_message_recipients(&self.recipients, "EncryptMessage")?;
        }
        util::prepare_aead_decryption_context(
            "Encrypt",
            &self.protected,
            &self.unprotected,
            &self.protected_raw,
            alg,
            nonce_size,
            base_iv,
            external_aad,
            understood_critical_headers,
            recheck,
        )
    }

    /// Stores externally produced ciphertext bytes on this message.
    pub fn set_ciphertext(
        &mut self,
        ciphertext: impl Into<Vec<u8>>,
        detached: bool,
    ) -> Result<(), Error> {
        validate_message_recipients(&self.recipients, "EncryptMessage")?;
        if let util::OperationState::Awaiting(inputs) = &self.state {
            inputs.check(self.payload.as_deref(), &self.unprotected)?;
        }
        util::sync_protected_raw(
            &self.protected,
            &self.unprotected,
            &mut self.protected_raw,
            &self.state,
        )?;
        self.ciphertext = ciphertext.into();
        self.ciphertext_detached = detached;
        self.state = util::OperationState::Complete;
        Ok(())
    }

    util::impl_cose_encoding_methods!(
        iana::CBORTagCOSEEncrypt,
        tag::ENCRYPT_PREFIX,
        tag::CWT_ENCRYPT_PREFIX
    );

    fn encode(&self, prefix: &[u8], recheck: bool) -> Result<Vec<u8>, Error> {
        self.state
            .require_complete("EncryptMessage must be encrypted before encoding")?;
        if recheck {
            validate_message_recipients(&self.recipients, "EncryptMessage")?;
            validate_layer(&self.protected, &self.unprotected, &self.protected_raw)?;
        }
        let ciphertext = (!self.ciphertext_detached).then_some(self.ciphertext.as_slice());
        let mut out = util::begin_message_array(
            prefix,
            4,
            &self.protected_raw,
            &self.unprotected,
            ciphertext,
            self.recipients.len().saturating_mul(32) + 1,
        )?;
        util::write_recipients_array(&mut out, &self.recipients)?;
        Ok(out)
    }

    /// Decodes a COSE_Encrypt message (tagged or untagged) without decrypting.
    pub fn from_slice(data: &[u8]) -> Result<Self, Error> {
        let body = tag::message_body(data, Self::TAG)?;
        let wire: EncryptWire = cbor2::from_slice(body)?;
        validate_decoded_recipients(&wire.recipients, "EncryptMessage")?;
        let protected = decode_protected(&wire.protected)?;
        validate_header_buckets(&protected, &wire.unprotected)?;
        let (ciphertext, ciphertext_detached) = match wire.ciphertext {
            Some(ciphertext) => (ciphertext, false),
            None => (Vec::new(), true),
        };
        Ok(EncryptMessage {
            protected,
            unprotected: wire.unprotected,
            payload: None,
            recipients: wire.recipients,
            ciphertext,
            ciphertext_detached,
            protected_raw: wire.protected,
            state: util::OperationState::Complete,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_metadata_declares_tagged_array_shape() {
        assert_eq!(EncryptWire::TAG, Some(iana::CBORTagCOSEEncrypt));
        const { assert!(EncryptWire::ARRAY) };
    }
}
