//! COSE_Mac: MACed message with recipients (RFC 9052 §6.1).

use cbor2::Cbor;

use crate::{
    header::{decode_protected, validate_header_buckets, validate_layer},
    iana,
    recipient::{validate_decoded_recipients, validate_message_recipients},
    tag, util, Error, Header, Label, Macer, Recipient,
};

#[derive(Clone, Debug, PartialEq, Cbor)]
#[cbor(tag = 97, array)]
struct MacWire {
    #[serde(with = "serde_bytes")]
    protected: Vec<u8>,
    #[serde(deserialize_with = "crate::header::deserialize_checked")]
    unprotected: Header,
    #[serde(with = "serde_bytes")]
    payload: Option<Vec<u8>>,
    #[serde(with = "serde_bytes")]
    tag: Vec<u8>,
    recipients: Vec<Recipient>,
}

/// A COSE_Mac message (MAC with one or more recipients).
///
/// Reference: <https://datatracker.ietf.org/doc/html/rfc9052#name-maced-message-with-recipien>.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct MacMessage {
    /// Protected header parameters (e.g. `alg`).
    pub protected: Header,
    /// Unprotected header parameters.
    pub unprotected: Header,
    /// The payload, or `None` when detached.
    pub payload: Option<Vec<u8>>,
    /// The recipients that can recover the MAC key.
    pub recipients: Vec<Recipient>,
    tag: Vec<u8>,
    protected_raw: Vec<u8>,
    state: util::OperationState<util::PreparedPayload>,
}

impl MacMessage {
    util::impl_single_auth_methods!(
        msg: MacMessage,
        name: "MacMessage",
        context: "MAC",
        prefix: tag::MAC_PREFIX,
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
        if detached_payload.is_none() {
            util::require_embedded_payload(&self.payload, "MacMessage::prepare_tag")?;
        }
        validate_message_recipients(&self.recipients, "MacMessage")?;
        util::prepare_auth_input(
            "MAC",
            "MacMessage::prepare_tag",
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
        validate_message_recipients(&self.recipients, "MacMessage")?;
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

    util::impl_cose_encoding_methods!(iana::CBORTagCOSEMac, tag::MAC_PREFIX, tag::CWT_MAC_PREFIX);

    fn encode(&self, prefix: &[u8], recheck: bool) -> Result<Vec<u8>, Error> {
        self.state
            .require_complete("MacMessage must be computed before encoding")?;
        if recheck {
            validate_message_recipients(&self.recipients, "MacMessage")?;
            validate_layer(&self.protected, &self.unprotected, &self.protected_raw)?;
        }
        let mut out = util::begin_message_array(
            prefix,
            5,
            &self.protected_raw,
            &self.unprotected,
            self.payload.as_deref(),
            util::bstr_encoded_len(&self.tag) + self.recipients.len().saturating_mul(32) + 1,
        )?;
        util::write_bstr(&mut out, &self.tag);
        util::write_recipients_array(&mut out, &self.recipients)?;
        Ok(out)
    }

    /// Decodes a COSE_Mac message (tagged or untagged) without verifying it.
    pub fn from_slice(data: &[u8]) -> Result<Self, Error> {
        let body = tag::message_body(data, Self::TAG)?;
        let wire: MacWire = cbor2::from_slice(body)?;
        validate_decoded_recipients(&wire.recipients, "MacMessage")?;
        let protected = decode_protected(&wire.protected)?;
        validate_header_buckets(&protected, &wire.unprotected)?;
        Ok(MacMessage {
            protected,
            unprotected: wire.unprotected,
            payload: wire.payload,
            recipients: wire.recipients,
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
        if recheck {
            validate_message_recipients(&self.recipients, "MacMessage")?;
        }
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
        assert_eq!(MacWire::TAG, Some(iana::CBORTagCOSEMac));
        const { assert!(MacWire::ARRAY) };
    }
}
