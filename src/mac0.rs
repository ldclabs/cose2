//! COSE_Mac0: MAC without recipients (RFC 9052 §6.2).

use cbor2::Cbor;

use crate::{
    header::{decode_protected, validate_header_buckets, validate_layer},
    iana, tag, util, Error, Header, Label, Macer,
};

#[derive(Clone, Debug, PartialEq, Cbor)]
#[cbor(tag = 17, array)]
struct Mac0Wire {
    #[serde(with = "serde_bytes")]
    protected: Vec<u8>,
    #[serde(deserialize_with = "crate::header::deserialize_checked")]
    unprotected: Header,
    #[serde(with = "serde_bytes")]
    payload: Option<Vec<u8>>,
    #[serde(with = "serde_bytes")]
    tag: Vec<u8>,
}

/// A COSE_Mac0 message.
///
/// Reference: <https://datatracker.ietf.org/doc/html/rfc9052#name-maced-messages-with-implici>.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Mac0Message {
    /// Protected header parameters (e.g. `alg`), authenticated by the tag.
    pub protected: Header,
    /// Unprotected header parameters (e.g. `kid`).
    pub unprotected: Header,
    /// The payload, or `None` when detached.
    pub payload: Option<Vec<u8>>,
    tag: Vec<u8>,
    protected_raw: Vec<u8>,
    state: util::OperationState<util::PreparedPayload>,
}

impl Mac0Message {
    util::impl_single_auth_methods!(
        msg: Mac0Message,
        name: "Mac0Message",
        context: "MAC0",
        prefix: tag::MAC0_PREFIX,
        field: tag,
        to_be_fn: to_be_maced,
        prepare_fn: prepare_tag,
        prepare_detached_fn: prepare_detached_tag,
        prepare_input_fn: prepare_tag_input,
        create_trait: Macer,
        create_call: mac_create,
        create_fn: compute,
        create_detached_fn: compute_detached,
        create_encode_fn: compute_and_encode,
        create_detached_encode_fn: compute_detached_and_encode,
        verify_trait: Macer,
        accessor_fn: tag,
    );

    fn prepare_tag_input(
        &mut self,
        alg: Option<Label>,
        kid: Option<&[u8]>,
        detached_payload: Option<&[u8]>,
        external_aad: Option<&[u8]>,
    ) -> Result<Vec<u8>, Error> {
        util::prepare_auth_input(
            "MAC0",
            "Mac0Message::prepare_tag",
            &mut self.protected,
            &mut self.unprotected,
            &self.payload,
            detached_payload,
            alg,
            kid,
            external_aad,
            &mut self.protected_raw,
            &mut self.tag,
            &mut self.state,
        )
    }

    /// Stores externally produced tag bytes on this message.
    pub fn set_tag(&mut self, tag: impl Into<Vec<u8>>) -> Result<(), Error> {
        util::attach_auth_result(
            &self.protected,
            &self.unprotected,
            self.payload.as_deref(),
            &mut self.protected_raw,
            &mut self.tag,
            &mut self.state,
            tag.into(),
        )
    }

    util::impl_cose_encoding_methods!(
        iana::CBORTagCOSEMac0,
        tag::MAC0_PREFIX,
        tag::CWT_MAC0_PREFIX
    );

    fn encode(&self, prefix: &[u8], recheck: bool) -> Result<Vec<u8>, Error> {
        self.state
            .require_complete("Mac0Message must be computed before encoding")?;
        if recheck {
            validate_layer(&self.protected, &self.unprotected, &self.protected_raw)?;
        }
        let mut out = util::begin_message_array(
            prefix,
            4,
            &self.protected_raw,
            &self.unprotected,
            self.payload.as_deref(),
            util::bstr_encoded_len(&self.tag),
        )?;
        util::write_bstr(&mut out, &self.tag);
        Ok(out)
    }

    /// Decodes a COSE_Mac0 message (tagged or untagged) without verifying it.
    pub fn from_slice(data: &[u8]) -> Result<Self, Error> {
        let body = tag::message_body(data, Self::TAG)?;
        let wire: Mac0Wire = cbor2::from_slice(body)?;
        let protected = decode_protected(&wire.protected)?;
        validate_header_buckets(&protected, &wire.unprotected)?;
        Ok(Mac0Message {
            protected,
            unprotected: wire.unprotected,
            payload: wire.payload,
            tag: wire.tag,
            protected_raw: wire.protected,
            state: util::OperationState::Complete,
        })
    }

    fn verify_payload(
        &self,
        macer: &dyn Macer,
        payload: &[u8],
        external_aad: &[u8],
        recheck: bool,
    ) -> Result<(), Error> {
        util::verify_layer_headers(
            &self.protected,
            &self.unprotected,
            &self.protected_raw,
            macer.understood_critical_headers(),
            macer.alg(),
            recheck,
        )?;
        let tbm = Self::to_be_maced(&self.protected_raw, external_aad, payload)?;
        macer.mac_verify(&tbm, &self.tag)
    }

    util::impl_hash_envelope_method!();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_metadata_declares_tagged_array_shape() {
        assert_eq!(Mac0Wire::TAG, Some(iana::CBORTagCOSEMac0));
        const { assert!(Mac0Wire::ARRAY) };
    }
}
