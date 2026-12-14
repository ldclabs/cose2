//! COSE_Encrypt0: single-recipient encryption (RFC 9052 §5.2).

use cbor2::Cbor;

use crate::{
    header::{decode_protected, validate_header_buckets, validate_layer},
    hpke, iana, tag, util, EncryptionContext, Encryptor, Error, Header, HpkeContext,
    HpkeDecryptContext, HpkeHeaderLabels, HpkeOpener, HpkeSealed, HpkeSealer, Label,
};

#[derive(Clone, Debug, PartialEq, Cbor)]
#[cbor(tag = 16, array)]
struct Encrypt0Wire {
    #[serde(with = "serde_bytes")]
    protected: Vec<u8>,
    #[serde(deserialize_with = "crate::header::deserialize_checked")]
    unprotected: Header,
    #[serde(with = "serde_bytes")]
    ciphertext: Option<Vec<u8>>,
}

/// A COSE_Encrypt0 message.
///
/// Symmetric encryption takes a full `IV` or a `Partial IV` plus
/// [`Encryptor::base_iv`]. COSE-HPKE derives its nonce internally.
///
/// Reference: <https://datatracker.ietf.org/doc/html/rfc9052#name-single-recipient-encrypted>.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Encrypt0Message {
    /// Protected header parameters (e.g. `alg`).
    pub protected: Header,
    /// Unprotected header parameters (e.g. `iv`, `kid`).
    pub unprotected: Header,
    /// The plaintext payload (set after a successful [`decrypt`](Self::decrypt)).
    pub payload: Option<Vec<u8>>,
    ciphertext: Vec<u8>,
    ciphertext_detached: bool,
    protected_raw: Vec<u8>,
    state: util::OperationState<PendingEncryption>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum PendingEncryption {
    Aead(util::PreparedEncryption),
    Hpke(util::PreparedPayload, hpke::PreparedHpkeHeaders),
}

impl Encrypt0Message {
    util::impl_aead_message_methods!(
        Encrypt0Message,
        "Encrypt0Message",
        "Encrypt0",
        tag::ENCRYPT0_PREFIX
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
        self.state = util::OperationState::Awaiting(PendingEncryption::Aead(inputs));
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
        let context = util::prepare_aead_context(
            "Encrypt0",
            "Encrypt0Message::prepare_encryption",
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
            .require_complete("Encrypt0Message must be decoded before decrypting")?;
        util::prepare_aead_decryption_context(
            "Encrypt0",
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
        match &self.state {
            util::OperationState::Awaiting(PendingEncryption::Aead(inputs)) => {
                inputs.check(self.payload.as_deref(), &self.unprotected)?;
            }
            util::OperationState::Awaiting(PendingEncryption::Hpke(_, _)) => {
                return Err(Error::invalid_state(
                    "use set_hpke_ciphertext after preparing COSE-HPKE encryption",
                ));
            }
            util::OperationState::Prepared => {
                return Err(Error::invalid_state(
                    "Encrypt0Message has an aborted encryption; call prepare_encryption before set_ciphertext",
                ));
            }
            util::OperationState::New | util::OperationState::Complete => {}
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
        iana::CBORTagCOSEEncrypt0,
        tag::ENCRYPT0_PREFIX,
        tag::CWT_ENCRYPT0_PREFIX
    );

    fn encode(&self, prefix: &[u8], recheck: bool) -> Result<Vec<u8>, Error> {
        self.state
            .require_complete("Encrypt0Message must be encrypted before encoding")?;
        if recheck {
            validate_layer(&self.protected, &self.unprotected, &self.protected_raw)?;
        }
        let ciphertext = (!self.ciphertext_detached).then_some(self.ciphertext.as_slice());
        util::begin_message_array(
            prefix,
            3,
            &self.protected_raw,
            &self.unprotected,
            ciphertext,
            0,
        )
    }

    /// Decodes a COSE_Encrypt0 message (tagged or untagged) without decrypting.
    pub fn from_slice(data: &[u8]) -> Result<Self, Error> {
        let body = tag::message_body(data, Self::TAG)?;
        let wire: Encrypt0Wire = cbor2::from_slice(body)?;
        let protected = decode_protected(&wire.protected)?;
        validate_header_buckets(&protected, &wire.unprotected)?;
        let (ciphertext, ciphertext_detached) = match wire.ciphertext {
            Some(ciphertext) => (ciphertext, false),
            None => (Vec::new(), true),
        };
        Ok(Encrypt0Message {
            protected,
            unprotected: wire.unprotected,
            payload: None,
            ciphertext,
            ciphertext_detached,
            protected_raw: wire.protected,
            state: util::OperationState::Complete,
        })
    }

    /// Prepares this message for external or async COSE-HPKE Integrated
    /// Encryption (`draft-ietf-cose-hpke-27` §3.2).
    pub fn prepare_hpke_encryption(
        &mut self,
        labels: &HpkeHeaderLabels,
        alg: Option<Label>,
        kid: Option<&[u8]>,
        psk_id: Option<&[u8]>,
        external_aad: Option<&[u8]>,
        info: Option<&[u8]>,
    ) -> Result<HpkeContext, Error> {
        let context = self.hpke_encryption_context(labels, alg, kid, psk_id, external_aad, info)?;
        self.state = util::OperationState::Awaiting(PendingEncryption::Hpke(
            util::PreparedPayload::new(self.payload.as_deref()),
            hpke::PreparedHpkeHeaders::new(labels, &self.unprotected)?,
        ));
        Ok(context)
    }

    fn hpke_encryption_context(
        &mut self,
        labels: &HpkeHeaderLabels,
        alg: Option<Label>,
        kid: Option<&[u8]>,
        psk_id: Option<&[u8]>,
        external_aad: Option<&[u8]>,
        info: Option<&[u8]>,
    ) -> Result<HpkeContext, Error> {
        util::require_plaintext(&self.payload, "Encrypt0Message::prepare_hpke_encryption")?;
        let protected_raw = hpke::prepare_hpke_headers(
            &mut self.protected,
            &mut self.unprotected,
            labels,
            alg,
            kid,
            false,
            psk_id,
        )?;
        let aad = Self::to_be_encrypted(&protected_raw, external_aad.unwrap_or(&[]))?;
        self.unprotected.remove(labels.ek.clone());
        self.protected_raw = protected_raw;
        self.state = util::OperationState::Prepared;
        self.ciphertext.clear();
        self.ciphertext_detached = false;
        Ok(HpkeContext {
            aad,
            info: info.unwrap_or(&[]).to_vec(),
            psk_id: psk_id.map(ToOwned::to_owned),
        })
    }

    /// Stores externally produced COSE-HPKE `enc` and ciphertext bytes on this
    /// message, writing `enc` to the unprotected `ek` header parameter.
    pub fn set_hpke_ciphertext(
        &mut self,
        labels: &HpkeHeaderLabels,
        enc: impl Into<Vec<u8>>,
        ciphertext: impl Into<Vec<u8>>,
        detached: bool,
    ) -> Result<(), Error> {
        match &self.state {
            util::OperationState::Awaiting(PendingEncryption::Hpke(payload, headers)) => {
                headers.check(labels, &self.unprotected)?;
                payload.check(self.payload.as_deref())?;
            }
            util::OperationState::Awaiting(PendingEncryption::Aead(_)) => {
                return Err(Error::invalid_state(
                    "use set_ciphertext after preparing AEAD encryption",
                ));
            }
            util::OperationState::Prepared => {
                return Err(Error::invalid_state(
                    "Encrypt0Message has an aborted encryption; call prepare_hpke_encryption before set_hpke_ciphertext",
                ));
            }
            util::OperationState::New | util::OperationState::Complete => {}
        }
        hpke::validate_hpke_header_placement(&self.protected, &self.unprotected, labels)?;
        let new_protected_raw = util::protected_raw_for_result(
            &self.protected,
            &self.unprotected,
            &self.protected_raw,
            &self.state,
        )?;
        self.ciphertext = HpkeSealed {
            enc: enc.into(),
            ciphertext: ciphertext.into(),
        }
        .attach(&mut self.unprotected, labels)?;
        if let Some(raw) = new_protected_raw {
            self.protected_raw = raw;
        }
        self.ciphertext_detached = detached;
        self.state = util::OperationState::Complete;
        Ok(())
    }

    /// Prepares this decoded COSE-HPKE `COSE_Encrypt0` message for external
    /// or async decryption.
    pub fn prepare_hpke_decryption(
        &self,
        labels: &HpkeHeaderLabels,
        alg: Option<Label>,
        psk_id: Option<&[u8]>,
        external_aad: Option<&[u8]>,
        info: Option<&[u8]>,
    ) -> Result<HpkeDecryptContext, Error> {
        self.prepare_hpke_decryption_with_crit(labels, alg, psk_id, external_aad, info, &[])
    }

    /// Prepares external COSE-HPKE decryption while accepting application
    /// critical headers.
    pub fn prepare_hpke_decryption_with_crit(
        &self,
        labels: &HpkeHeaderLabels,
        alg: Option<Label>,
        psk_id: Option<&[u8]>,
        external_aad: Option<&[u8]>,
        info: Option<&[u8]>,
        understood_critical_headers: &[Label],
    ) -> Result<HpkeDecryptContext, Error> {
        self.prepare_hpke_decryption_inner(
            labels,
            alg,
            psk_id,
            external_aad,
            info,
            understood_critical_headers,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_hpke_decryption_inner(
        &self,
        labels: &HpkeHeaderLabels,
        alg: Option<Label>,
        psk_id: Option<&[u8]>,
        external_aad: Option<&[u8]>,
        info: Option<&[u8]>,
        understood_critical_headers: &[Label],
        recheck: bool,
    ) -> Result<HpkeDecryptContext, Error> {
        self.state
            .require_complete("Encrypt0Message must be decoded before decrypting")?;
        if recheck {
            validate_layer(&self.protected, &self.unprotected, &self.protected_raw)?;
        }
        if !self.ciphertext_detached && self.ciphertext.is_empty() {
            return Err(Error::custom("COSE-HPKE ciphertext must not be empty"));
        }
        let (enc, resolved_psk_id) = hpke::extract_hpke_decryption_headers(
            &self.protected,
            &self.unprotected,
            labels,
            alg,
            psk_id,
            understood_critical_headers,
        )?;
        let aad = Self::to_be_encrypted(&self.protected_raw, external_aad.unwrap_or(&[]))?;
        Ok(HpkeDecryptContext {
            enc: enc.to_vec(),
            aad,
            info: info.unwrap_or(&[]).to_vec(),
            psk_id: resolved_psk_id,
        })
    }

    /// Encrypts the payload using COSE-HPKE Integrated Encryption mode.
    pub fn hpke_encrypt(
        &mut self,
        sealer: &dyn HpkeSealer,
        external_aad: Option<&[u8]>,
        info: Option<&[u8]>,
    ) -> Result<(), Error> {
        let labels = sealer.header_labels();
        let context = self.hpke_encryption_context(
            &labels,
            sealer.alg(),
            sealer.kid(),
            sealer.psk_id(),
            external_aad,
            info,
        )?;
        let plaintext = util::require_plaintext(&self.payload, "Encrypt0Message::hpke_encrypt")?;
        let sealed = sealer.seal(&context.info, &context.aad, plaintext)?;
        self.ciphertext = sealed.attach(&mut self.unprotected, &labels)?;
        self.state = util::OperationState::Complete;
        Ok(())
    }

    /// Encrypts the payload using COSE-HPKE and marks the ciphertext as detached.
    pub fn hpke_encrypt_detached(
        &mut self,
        sealer: &dyn HpkeSealer,
        external_aad: Option<&[u8]>,
        info: Option<&[u8]>,
    ) -> Result<&[u8], Error> {
        self.hpke_encrypt(sealer, external_aad, info)?;
        self.ciphertext_detached = true;
        Ok(&self.ciphertext)
    }

    /// Encrypts using COSE-HPKE and encodes the message to tagged COSE_Encrypt0 bytes.
    pub fn hpke_encrypt_and_encode(
        &mut self,
        sealer: &dyn HpkeSealer,
        external_aad: Option<&[u8]>,
        info: Option<&[u8]>,
    ) -> Result<Vec<u8>, Error> {
        self.hpke_encrypt(sealer, external_aad, info)?;
        self.encode(tag::ENCRYPT0_PREFIX, false)
    }

    /// Encrypts using COSE-HPKE with detached ciphertext and returns `(message, ciphertext)`.
    pub fn hpke_encrypt_detached_and_encode(
        &mut self,
        sealer: &dyn HpkeSealer,
        external_aad: Option<&[u8]>,
        info: Option<&[u8]>,
    ) -> Result<(Vec<u8>, Vec<u8>), Error> {
        self.hpke_encrypt_detached(sealer, external_aad, info)?;
        let encoded = self.encode(tag::ENCRYPT0_PREFIX, false)?;
        let ciphertext = std::mem::take(&mut self.ciphertext);
        Ok((encoded, ciphertext))
    }

    /// Decrypts a COSE-HPKE `COSE_Encrypt0` message using `opener`.
    pub fn hpke_decrypt(
        &mut self,
        opener: &dyn HpkeOpener,
        external_aad: Option<&[u8]>,
        info: Option<&[u8]>,
    ) -> Result<&[u8], Error> {
        self.hpke_decrypt_inner(opener, None, external_aad, info, true)
    }

    /// Decrypts a detached-ciphertext COSE-HPKE `COSE_Encrypt0` message.
    pub fn hpke_decrypt_detached(
        &mut self,
        opener: &dyn HpkeOpener,
        detached_ciphertext: &[u8],
        external_aad: Option<&[u8]>,
        info: Option<&[u8]>,
    ) -> Result<&[u8], Error> {
        self.hpke_decrypt_inner(opener, Some(detached_ciphertext), external_aad, info, true)
    }

    fn hpke_decrypt_inner(
        &mut self,
        opener: &dyn HpkeOpener,
        detached_ciphertext: Option<&[u8]>,
        external_aad: Option<&[u8]>,
        info: Option<&[u8]>,
        recheck: bool,
    ) -> Result<&[u8], Error> {
        self.state
            .require_complete("Encrypt0Message must be decoded before decrypting")?;
        match (self.ciphertext_detached, detached_ciphertext) {
            (true, None) => {
                return Err(Error::Custom(
                    "Encrypt0Message has detached ciphertext; use hpke_decrypt_detached".into(),
                ))
            }
            (false, Some(_)) => {
                return Err(Error::Custom(
                    "Encrypt0Message carries embedded ciphertext; use hpke_decrypt".into(),
                ))
            }
            _ => {}
        }
        let ct = detached_ciphertext.unwrap_or(&self.ciphertext);
        let plaintext = self.hpke_open(opener, ct, external_aad, info, recheck)?;
        if let Some(detached) = detached_ciphertext {
            self.ciphertext.clear();
            self.ciphertext.extend_from_slice(detached);
        }
        self.payload = Some(plaintext);
        Ok(self.payload.as_deref().expect("payload was just set"))
    }

    fn hpke_open(
        &self,
        opener: &dyn HpkeOpener,
        ciphertext: &[u8],
        external_aad: Option<&[u8]>,
        info: Option<&[u8]>,
        recheck: bool,
    ) -> Result<Vec<u8>, Error> {
        let context = self.prepare_hpke_decryption_inner(
            &opener.header_labels(),
            opener.alg(),
            opener.psk_id(),
            external_aad,
            info,
            opener.understood_critical_headers(),
            recheck,
        )?;
        hpke::checked_kid(&self.protected, &self.unprotected, opener.kid())?;
        if ciphertext.is_empty() {
            return Err(Error::custom("COSE-HPKE ciphertext must not be empty"));
        }
        opener.open(&context.enc, &context.info, &context.aad, ciphertext)
    }

    /// Decodes and decrypts a COSE-HPKE `COSE_Encrypt0` message in one step.
    pub fn hpke_decrypt_and_decode(
        opener: &dyn HpkeOpener,
        data: &[u8],
        external_aad: Option<&[u8]>,
        info: Option<&[u8]>,
    ) -> Result<Self, Error> {
        let mut msg = Self::from_slice(data)?;
        msg.hpke_decrypt_inner(opener, None, external_aad, info, false)?;
        Ok(msg)
    }

    /// Decodes and decrypts a detached-ciphertext COSE-HPKE `COSE_Encrypt0` message.
    pub fn hpke_decrypt_detached_and_decode(
        opener: &dyn HpkeOpener,
        data: &[u8],
        detached_ciphertext: &[u8],
        external_aad: Option<&[u8]>,
        info: Option<&[u8]>,
    ) -> Result<Self, Error> {
        let mut msg = Self::from_slice(data)?;
        msg.hpke_decrypt_inner(opener, Some(detached_ciphertext), external_aad, info, false)?;
        Ok(msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_metadata_declares_tagged_array_shape() {
        assert_eq!(Encrypt0Wire::TAG, Some(iana::CBORTagCOSEEncrypt0));
        const { assert!(Encrypt0Wire::ARRAY) };
    }
}
