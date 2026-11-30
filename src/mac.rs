//! COSE_Mac: MACed message with recipients (RFC 9052 §6.1).

use cbor2::Cbor;

use crate::{
    header::{decode_protected, validate_header_buckets, validate_layer},
    iana,
    recipient::{validate_decoded_recipients, validate_message_recipients},
    tag, util, Error, Header, Label, Macer, Recipient,
};

/// The on-the-wire COSE_Mac array: `[protected, unprotected, payload, tag, recipients]`.
// Private wire types are decoded only after `tag::message_body` validates
// their exact field kinds and rejects duplicate map keys. Decode byte strings
// directly into their final buffers and header maps without a second pass.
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
    /// Creates a new message with the given payload.
    pub fn new(payload: Option<Vec<u8>>) -> Self {
        MacMessage {
            payload,
            ..Default::default()
        }
    }

    /// Encodes the `MAC_structure` to be authenticated (RFC 9052 §6.3).
    ///
    /// This is the low-level helper for external or async MAC code. New
    /// messages should usually call [`prepare_tag`](Self::prepare_tag) or
    /// [`prepare_detached_tag`](Self::prepare_detached_tag) so the protected
    /// header bytes stored in the message match the bytes being MACed.
    pub fn to_be_maced(
        protected_raw: &[u8],
        external_aad: &[u8],
        payload: &[u8],
    ) -> Result<Vec<u8>, Error> {
        util::encode_structure(&(
            "MAC",
            serde_bytes::Bytes::new(protected_raw),
            serde_bytes::Bytes::new(external_aad),
            serde_bytes::Bytes::new(payload),
        ))
    }

    /// Prepares this embedded-payload message for an externally produced tag.
    ///
    /// The returned bytes are the `MAC_structure` that must be MACed. After an
    /// async or remote MAC service returns the tag bytes, call
    /// [`set_tag`](Self::set_tag) and then [`to_vec`](Self::to_vec).
    pub fn prepare_tag(
        &mut self,
        alg: Option<Label>,
        kid: Option<&[u8]>,
        external_aad: Option<&[u8]>,
    ) -> Result<Vec<u8>, Error> {
        let input = self.prepare_tag_input(alg, kid, None, external_aad)?;
        self.state =
            util::OperationState::Awaiting(util::PreparedPayload::new(self.payload.as_deref()));
        Ok(input)
    }

    /// Prepares this detached-payload message for an externally produced tag.
    ///
    /// The message's on-the-wire payload is set to `nil`; `detached_payload` is
    /// used only in the `MAC_structure`.
    pub fn prepare_detached_tag(
        &mut self,
        alg: Option<Label>,
        kid: Option<&[u8]>,
        detached_payload: &[u8],
        external_aad: Option<&[u8]>,
    ) -> Result<Vec<u8>, Error> {
        let input = self.prepare_tag_input(alg, kid, Some(detached_payload), external_aad)?;
        self.payload = None;
        self.state = util::OperationState::Awaiting(util::PreparedPayload::new(None));
        Ok(input)
    }

    fn prepare_tag_input(
        &mut self,
        alg: Option<Label>,
        kid: Option<&[u8]>,
        detached_payload: Option<&[u8]>,
        external_aad: Option<&[u8]>,
    ) -> Result<Vec<u8>, Error> {
        let payload = match detached_payload {
            Some(bytes) => bytes,
            None => util::require_embedded_payload(&self.payload, "MacMessage::prepare_tag")?,
        };
        validate_message_recipients(&self.recipients, "MacMessage")?;
        let raw = util::prepare_headers(&mut self.protected, &mut self.unprotected, alg, kid)?;
        let input = Self::to_be_maced(&raw, external_aad.unwrap_or_default(), payload)?;
        self.protected_raw = raw;
        self.tag.clear();
        self.state = util::OperationState::Prepared;
        Ok(input)
    }

    /// Stores externally produced tag bytes on this message.
    pub fn set_tag(&mut self, tag: impl Into<Vec<u8>>) -> Result<(), Error> {
        validate_message_recipients(&self.recipients, "MacMessage")?;
        if let util::OperationState::Awaiting(inputs) = &self.state {
            inputs.check(self.payload.as_deref())?;
        }
        util::sync_protected_raw(
            &self.protected,
            &self.unprotected,
            &mut self.protected_raw,
            &self.state,
        )?;
        self.tag = tag.into();
        self.state = util::OperationState::Complete;
        Ok(())
    }

    /// Computes the authentication tag with `macer`.
    pub fn compute(&mut self, macer: &dyn Macer, external_aad: Option<&[u8]>) -> Result<(), Error> {
        let input = self.prepare_tag_input(macer.alg(), macer.kid(), None, external_aad)?;
        self.tag = macer.mac_create(&input)?;
        self.state = util::OperationState::Complete;
        Ok(())
    }

    /// Computes the authentication tag over a detached payload.
    ///
    /// The message's on-the-wire payload is set to `nil`; `detached_payload`
    /// is used only in the `MAC_structure`.
    pub fn compute_detached(
        &mut self,
        macer: &dyn Macer,
        detached_payload: &[u8],
        external_aad: Option<&[u8]>,
    ) -> Result<(), Error> {
        let input = self.prepare_tag_input(
            macer.alg(),
            macer.kid(),
            Some(detached_payload),
            external_aad,
        )?;
        self.tag = macer.mac_create(&input)?;
        self.payload = None;
        self.state = util::OperationState::Complete;
        Ok(())
    }

    /// Computes the tag and encodes the message to tagged COSE_Mac bytes.
    pub fn compute_and_encode(
        &mut self,
        macer: &dyn Macer,
        external_aad: Option<&[u8]>,
    ) -> Result<Vec<u8>, Error> {
        self.compute(macer, external_aad)?;
        self.to_vec()
    }

    /// Computes a detached-payload tag and encodes the message to tagged COSE_Mac bytes.
    pub fn compute_detached_and_encode(
        &mut self,
        macer: &dyn Macer,
        detached_payload: &[u8],
        external_aad: Option<&[u8]>,
    ) -> Result<Vec<u8>, Error> {
        self.compute_detached(macer, detached_payload, external_aad)?;
        self.to_vec()
    }

    /// Encodes a computed message to tagged COSE_Mac bytes.
    pub fn to_vec(&self) -> Result<Vec<u8>, Error> {
        self.encode(tag::MAC_PREFIX)
    }

    /// Encodes this tagged COSE_Mac as a CWT (`61(97(...))`).
    pub fn to_cwt_vec(&self) -> Result<Vec<u8>, Error> {
        self.encode(tag::CWT_MAC_PREFIX)
    }

    /// Encodes a computed message to canonical COSE_Mac bytes without the CBOR tag.
    pub fn to_untagged_vec(&self) -> Result<Vec<u8>, Error> {
        self.encode(&[])
    }

    /// Serializes the wire array borrowing this message's buffers.
    fn encode(&self, prefix: &[u8]) -> Result<Vec<u8>, Error> {
        self.state
            .require_complete("MacMessage must be computed before encoding")?;
        validate_message_recipients(&self.recipients, "MacMessage")?;
        validate_layer(&self.protected, &self.unprotected, &self.protected_raw)?;
        let unprotected = util::header_raw(&self.unprotected)?;
        let recipients = util::canonical_raw(&self.recipients)?;
        util::encode_prefixed(
            prefix,
            &(
                serde_bytes::Bytes::new(&self.protected_raw),
                &unprotected,
                self.payload.as_deref().map(serde_bytes::Bytes::new),
                serde_bytes::Bytes::new(&self.tag),
                &recipients,
            ),
        )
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

    /// Verifies the authentication tag with `macer`.
    pub fn verify(&self, macer: &dyn Macer, external_aad: Option<&[u8]>) -> Result<(), Error> {
        self.state
            .require_complete("MacMessage must be decoded before verifying")?;
        let payload = util::require_embedded_payload(&self.payload, "MacMessage::verify")?;
        self.verify_payload(macer, payload, external_aad.unwrap_or(&[]))
    }

    /// Verifies the authentication tag over a detached payload.
    pub fn verify_detached(
        &self,
        macer: &dyn Macer,
        detached_payload: &[u8],
        external_aad: Option<&[u8]>,
    ) -> Result<(), Error> {
        self.state
            .require_complete("MacMessage must be decoded before verifying")?;
        if self.payload.is_some() {
            return Err(Error::Custom(
                "MacMessage carries an embedded payload; use verify".into(),
            ));
        }
        self.verify_payload(macer, detached_payload, external_aad.unwrap_or(&[]))
    }

    fn verify_payload(
        &self,
        macer: &dyn Macer,
        payload: &[u8],
        external_aad: &[u8],
    ) -> Result<(), Error> {
        validate_message_recipients(&self.recipients, "MacMessage")?;
        validate_layer(&self.protected, &self.unprotected, &self.protected_raw)?;
        self.protected
            .ensure_crit_understood(macer.understood_critical_headers())?;
        util::check_protected_alg(&self.protected, &self.unprotected, macer.alg())?;
        let tbm = Self::to_be_maced(&self.protected_raw, external_aad, payload)?;
        macer.mac_verify(&tbm, &self.tag)
    }

    /// Decodes and verifies a COSE_Mac message in one step.
    pub fn verify_and_decode(
        macer: &dyn Macer,
        data: &[u8],
        external_aad: Option<&[u8]>,
    ) -> Result<Self, Error> {
        let msg = Self::from_slice(data)?;
        msg.verify(macer, external_aad)?;
        Ok(msg)
    }

    /// Decodes and verifies a detached-payload COSE_Mac message in one step.
    pub fn verify_detached_and_decode(
        macer: &dyn Macer,
        data: &[u8],
        detached_payload: &[u8],
        external_aad: Option<&[u8]>,
    ) -> Result<Self, Error> {
        let msg = Self::from_slice(data)?;
        msg.verify_detached(macer, detached_payload, external_aad)?;
        Ok(msg)
    }

    /// Returns the authentication tag (empty until computed/decoded).
    pub fn tag(&self) -> &[u8] {
        &self.tag
    }

    /// Returns the protected-header bytes used in the MAC structure.
    pub fn protected_raw(&self) -> &[u8] {
        &self.protected_raw
    }

    /// Extracts and validates RFC 9995 Hash Envelope metadata from this message.
    pub fn hash_envelope(&self) -> Result<crate::HashEnvelope, Error> {
        if self.state.initialized() {
            validate_layer(&self.protected, &self.unprotected, &self.protected_raw)?;
        } else {
            validate_header_buckets(&self.protected, &self.unprotected)?;
        }
        crate::HashEnvelope::from_headers(&self.protected, &self.unprotected)
    }

    /// The on-the-wire CBOR tag for COSE_Mac.
    pub const TAG: u64 = iana::CBORTagCOSEMac;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_cbor_shape<T: cbor2::Cbor>(tag: Option<u64>, array: bool) {
        assert_eq!(T::TAG, tag);
        assert_eq!(T::ARRAY, array);
    }

    #[test]
    fn wire_metadata_declares_tagged_array_shape() {
        assert_cbor_shape::<MacWire>(Some(iana::CBORTagCOSEMac), true);
    }
}
