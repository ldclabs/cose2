//! COSE_Sign1: signing with one signer (RFC 9052 §4.2).

use cbor2::Cbor;

use crate::{
    header::{decode_protected_with_limits, validate_header_buckets, validate_layer},
    iana, tag, util, CborLimits, Error, Header, Label, Signer, Verifier,
};

#[derive(Clone, Debug, PartialEq, Cbor)]
#[cbor(tag = 18, array)]
struct Sign1Wire {
    #[serde(with = "serde_bytes")]
    protected: Vec<u8>,
    #[serde(deserialize_with = "crate::header::deserialize_checked")]
    unprotected: Header,
    #[serde(with = "serde_bytes")]
    payload: Option<Vec<u8>>,
    #[serde(with = "serde_bytes")]
    signature: Vec<u8>,
}

/// A COSE_Sign1 message.
///
/// Reference: <https://datatracker.ietf.org/doc/html/rfc9052#name-signing-with-one-signer>.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Sign1Message {
    /// Protected header parameters (e.g. `alg`), authenticated by the signature.
    pub protected: Header,
    /// Unprotected header parameters (e.g. `kid`).
    pub unprotected: Header,
    /// The payload, or `None` when detached.
    pub payload: Option<Vec<u8>>,
    signature: Vec<u8>,
    protected_raw: Vec<u8>,
    state: util::OperationState<util::PreparedPayload>,
}

impl Sign1Message {
    util::impl_single_auth_methods!(
        msg: Sign1Message,
        name: "Sign1Message",
        context: "Signature1",
        prefix: tag::SIGN1_PREFIX,
        field: signature,
        to_be_fn: to_be_signed,
        prepare_fn: prepare_signature,
        prepare_detached_fn: prepare_detached_signature,
        prepare_input_fn: prepare_signature_input,
        create_trait: Signer,
        create_call: sign,
        create_fn: sign,
        create_detached_fn: sign_detached,
        create_encode_fn: sign_and_encode,
        create_detached_encode_fn: sign_detached_and_encode,
        verify_trait: Verifier,
        accessor_fn: signature,
    );

    fn prepare_signature_input(
        &mut self,
        alg: Option<Label>,
        kid: Option<&[u8]>,
        detached_payload: Option<&[u8]>,
        external_aad: Option<&[u8]>,
    ) -> Result<Vec<u8>, Error> {
        util::prepare_auth_input(
            "Signature1",
            "Sign1Message::prepare_signature",
            &mut self.protected,
            &mut self.unprotected,
            &self.payload,
            detached_payload,
            alg,
            kid,
            external_aad,
            &mut self.protected_raw,
            &mut self.signature,
            &mut self.state,
        )
    }

    /// Stores externally produced signature bytes on this message.
    pub fn set_signature(&mut self, signature: impl Into<Vec<u8>>) -> Result<(), Error> {
        util::attach_auth_result(
            &self.protected,
            &self.unprotected,
            self.payload.as_deref(),
            &mut self.protected_raw,
            &mut self.signature,
            &mut self.state,
            signature.into(),
        )
    }

    util::impl_cose_encoding_methods!(
        iana::CBORTagCOSESign1,
        tag::SIGN1_PREFIX,
        tag::CWT_SIGN1_PREFIX
    );

    fn encode(&self, prefix: &[u8], recheck: bool) -> Result<Vec<u8>, Error> {
        self.state
            .require_complete("Sign1Message must be signed before encoding")?;
        if recheck {
            self.validate_headers()?;
        }
        let mut out = util::begin_message_array(
            prefix,
            4,
            &self.protected_raw,
            &self.unprotected,
            self.payload.as_deref(),
            util::bstr_encoded_len(&self.signature),
        )?;
        util::write_bstr(&mut out, &self.signature);
        Ok(out)
    }

    /// Decodes a COSE_Sign1 message (tagged or untagged) without verifying it.
    pub fn from_slice(data: &[u8]) -> Result<Self, Error> {
        Self::from_slice_with_limits(data, CborLimits::default())
    }

    /// Decodes a COSE_Sign1 message with caller-selected CBOR limits.
    ///
    /// `limits` applies to both the outer message and the embedded protected
    /// header map; set [`CborLimits::require_definite`] to reject
    /// indefinite-length items anywhere in the message.
    pub fn from_slice_with_limits(data: &[u8], limits: CborLimits) -> Result<Self, Error> {
        let (body, remaining_items) = tag::message_body_with_limits(data, Self::TAG, limits)?;
        let wire: Sign1Wire = crate::strict::from_slice_with_limits(body, limits)?;
        let inner_limits = CborLimits {
            max_items: remaining_items,
            ..limits
        };
        let protected = decode_protected_with_limits(&wire.protected, inner_limits)?;
        validate_header_buckets(&protected, &wire.unprotected)?;
        Ok(Sign1Message {
            protected,
            unprotected: wire.unprotected,
            payload: wire.payload,
            signature: wire.signature,
            protected_raw: wire.protected,
            state: util::OperationState::Complete,
        })
    }

    fn verify_payload(
        &self,
        verifier: &dyn Verifier,
        payload: &[u8],
        external_aad: &[u8],
        recheck: bool,
    ) -> Result<(), Error> {
        util::verify_layer_headers(
            &self.protected,
            &self.unprotected,
            &self.protected_raw,
            verifier.understood_critical_headers(),
            verifier.alg(),
            recheck,
        )?;
        let tbs = Self::to_be_signed(&self.protected_raw, external_aad, payload)?;
        verifier.verify(&tbs, &self.signature)
    }

    /// Rechecks the public header buckets of a signed or decoded message.
    pub fn validate_headers(&self) -> Result<(), Error> {
        validate_layer(&self.protected, &self.unprotected, &self.protected_raw)
    }

    util::impl_hash_envelope_method!();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_metadata_declares_tagged_array_shape() {
        assert_eq!(Sign1Wire::TAG, Some(iana::CBORTagCOSESign1));
        const { assert!(Sign1Wire::ARRAY) };
    }
}
