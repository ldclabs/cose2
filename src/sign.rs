//! COSE_Sign: signing with one or more signers (RFC 9052 §4.1).

use cbor2::Cbor;

use crate::{
    header::{decode_protected, encode_protected, validate_header_buckets, validate_layer},
    iana, tag, util, Error, Header, Label, Signer, Verifier,
};

/// The on-the-wire COSE_Signature array: `[protected, unprotected, signature]`.
// Private wire types are decoded only after `tag::message_body` validates
// their exact field kinds and rejects duplicate map keys. Decode byte strings
// directly into their final buffers and header maps without a second pass.
#[derive(Clone, Debug, PartialEq, Cbor)]
#[cbor(array)]
struct SignatureWire {
    #[serde(with = "serde_bytes")]
    protected: Vec<u8>,
    #[serde(deserialize_with = "crate::header::deserialize_checked")]
    unprotected: Header,
    #[serde(with = "serde_bytes")]
    signature: Vec<u8>,
}

/// The on-the-wire COSE_Sign array: `[protected, unprotected, payload, signatures]`.
#[derive(Clone, Debug, PartialEq, Cbor)]
#[cbor(tag = 98, array)]
struct SignWire {
    #[serde(with = "serde_bytes")]
    protected: Vec<u8>,
    #[serde(deserialize_with = "crate::header::deserialize_checked")]
    unprotected: Header,
    #[serde(with = "serde_bytes")]
    payload: Option<Vec<u8>>,
    signatures: Vec<SignatureWire>,
}

/// Borrowed encode-only view of a COSE_Signature, sharing its buffers.
struct SignatureRef<'a>(&'a Signature);

impl serde::Serialize for SignatureRef<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        (
            serde_bytes::Bytes::new(&self.0.protected_raw),
            &self.0.unprotected,
            serde_bytes::Bytes::new(&self.0.signature),
        )
            .serialize(serializer)
    }
}

struct SignaturesRef<'a>(&'a [Signature]);

impl serde::Serialize for SignaturesRef<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut sequence = serializer.serialize_seq(Some(self.0.len()))?;
        for signature in self.0 {
            sequence.serialize_element(&SignatureRef(signature))?;
        }
        sequence.end()
    }
}

/// A COSE_Signature inside a [`SignMessage`].
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Signature {
    /// Protected header parameters of this signature (e.g. `alg`).
    pub protected: Header,
    /// Unprotected header parameters of this signature (e.g. `kid`).
    pub unprotected: Header,
    signature: Vec<u8>,
    protected_raw: Vec<u8>,
    state: util::OperationState,
}

impl Signature {
    /// Creates an unsigned COSE_Signature with empty header buckets.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an unsigned COSE_Signature with optional `alg` and `kid`.
    pub fn with_alg_kid(alg: Option<Label>, kid: Option<&[u8]>) -> Self {
        let mut signature = Self::new();
        if let Some(alg) = alg {
            signature.protected.set_alg(alg);
        }
        if let Some(kid) = kid {
            signature.unprotected.set_kid(kid.to_vec());
        }
        signature
    }

    /// Returns the signature's `kid`, read from the protected header first and
    /// then the unprotected header (RFC 9052 §3).
    fn kid(&self) -> Result<Option<&[u8]>, Error> {
        match self.protected.kid()? {
            Some(kid) => Ok(Some(kid)),
            None => self.unprotected.kid(),
        }
    }

    /// Returns the raw signature bytes.
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }

    /// Returns the protected-header bytes used in this signature structure.
    pub fn protected_raw(&self) -> &[u8] {
        &self.protected_raw
    }

    fn validate_complete(&self) -> Result<(), Error> {
        self.state.require_complete("COSE_Signature is unsigned")?;
        validate_layer(&self.protected, &self.unprotected, &self.protected_raw)
    }

    /// Stores externally produced signature bytes on this signature.
    ///
    /// If no protected bytes were prepared yet, this method serializes the
    /// current protected header canonically, which is valid for newly built
    /// signatures.
    pub fn set_signature(&mut self, signature: impl Into<Vec<u8>>) -> Result<(), Error> {
        util::sync_protected_raw(
            &self.protected,
            &self.unprotected,
            &mut self.protected_raw,
            &self.state,
        )?;
        self.signature = signature.into();
        self.state = util::OperationState::Complete;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PreparedSigner {
    protected: Vec<u8>,
    unprotected_alg: Option<Label>,
    kid: Option<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PreparedSignatures {
    payload: util::PreparedPayload,
    signers: Vec<PreparedSigner>,
}

impl PreparedSignatures {
    fn check(&self, message: &SignMessage) -> Result<(), Error> {
        self.payload.check(message.payload.as_deref())?;
        if self.signers.len() != message.signatures.len() {
            return Err(Error::invalid_state(
                "signature list changed after preparation",
            ));
        }
        for (expected, slot) in self.signers.iter().zip(&message.signatures) {
            if !slot.state.initialized()
                || expected.protected != slot.protected_raw
                || expected.unprotected_alg != slot.unprotected.alg()?
                || expected.kid.as_deref() != slot.kid()?
            {
                return Err(Error::invalid_state(
                    "signer headers or order changed after preparation",
                ));
            }
        }
        Ok(())
    }
}

/// A COSE_Sign message (one or more signers).
///
/// Reference: <https://datatracker.ietf.org/doc/html/rfc9052#name-signing-with-one-or-more-si>.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SignMessage {
    /// Body protected header parameters.
    pub protected: Header,
    /// Body unprotected header parameters.
    pub unprotected: Header,
    /// The payload, or `None` when detached.
    pub payload: Option<Vec<u8>>,
    /// The signatures.
    pub signatures: Vec<Signature>,
    protected_raw: Vec<u8>,
    state: util::OperationState<PreparedSignatures>,
}

impl SignMessage {
    /// Creates a new, unsigned message with the given payload.
    pub fn new(payload: Option<Vec<u8>>) -> Self {
        SignMessage {
            payload,
            ..Default::default()
        }
    }

    /// Encodes the `Sig_structure` to be signed by one signer (RFC 9052 §4.4).
    ///
    /// This is the low-level helper for external or async signing code. New
    /// messages should usually call [`prepare_signatures`](Self::prepare_signatures)
    /// or [`prepare_detached_signatures`](Self::prepare_detached_signatures) so
    /// the body and per-signature protected bytes stored in the message match
    /// the bytes being signed.
    pub fn to_be_signed(
        body_protected: &[u8],
        sign_protected: &[u8],
        external_aad: &[u8],
        payload: &[u8],
    ) -> Result<Vec<u8>, Error> {
        util::encode_structure(&(
            "Signature",
            serde_bytes::Bytes::new(body_protected),
            serde_bytes::Bytes::new(sign_protected),
            serde_bytes::Bytes::new(external_aad),
            serde_bytes::Bytes::new(payload),
        ))
    }

    /// Prepares this embedded-payload message for external signatures.
    ///
    /// `signatures` provides the per-signature protected and unprotected header
    /// buckets. The returned vector has the same order and contains the
    /// `Sig_structure` bytes each external signer must sign. After async or
    /// remote signers return signature bytes, call
    /// [`set_signatures`](Self::set_signatures) and then [`to_vec`](Self::to_vec).
    pub fn prepare_signatures(
        &mut self,
        signatures: Vec<Signature>,
        external_aad: Option<&[u8]>,
    ) -> Result<Vec<Vec<u8>>, Error> {
        self.prepare_external_signatures(signatures, None, external_aad)
    }

    /// Prepares this detached-payload message for external signatures.
    ///
    /// The message's on-the-wire payload is set to `nil`; `detached_payload` is
    /// used only in each `Sig_structure`.
    pub fn prepare_detached_signatures(
        &mut self,
        signatures: Vec<Signature>,
        detached_payload: &[u8],
        external_aad: Option<&[u8]>,
    ) -> Result<Vec<Vec<u8>>, Error> {
        self.prepare_external_signatures(signatures, Some(detached_payload), external_aad)
    }

    fn prepare_external_signatures(
        &mut self,
        mut signatures: Vec<Signature>,
        detached_payload: Option<&[u8]>,
        external_aad: Option<&[u8]>,
    ) -> Result<Vec<Vec<u8>>, Error> {
        let payload = match detached_payload {
            Some(bytes) => bytes,
            None => {
                util::require_embedded_payload(&self.payload, "SignMessage::prepare_signatures")?
            }
        };
        let raw = self.prepare_signature_headers(&mut signatures)?;
        let mut inputs = Vec::with_capacity(signatures.len());
        let mut signers = Vec::with_capacity(signatures.len());
        for signature in &signatures {
            inputs.push(Self::to_be_signed(
                &raw,
                &signature.protected_raw,
                external_aad.unwrap_or_default(),
                payload,
            )?);
            signers.push(PreparedSigner {
                protected: signature.protected_raw.clone(),
                unprotected_alg: signature.unprotected.alg()?,
                kid: signature.kid()?.map(ToOwned::to_owned),
            });
        }
        if detached_payload.is_some() {
            self.payload = None;
        }
        self.state = util::OperationState::Awaiting(PreparedSignatures {
            payload: util::PreparedPayload::new(self.payload.as_deref()),
            signers,
        });
        self.protected_raw = raw;
        self.signatures = signatures;
        Ok(inputs)
    }

    fn prepare_signature_headers(&self, signatures: &mut [Signature]) -> Result<Vec<u8>, Error> {
        if signatures.is_empty() {
            return Err(Error::Custom(
                "SignMessage requires at least one signature".into(),
            ));
        }
        validate_header_buckets(&self.protected, &self.unprotected)?;
        let protected_raw = encode_protected(&self.protected)?;
        for signature in signatures {
            validate_header_buckets(&signature.protected, &signature.unprotected)?;
            let sign_protected_raw = encode_protected(&signature.protected)?;
            signature.protected_raw = sign_protected_raw;
            signature.state = util::OperationState::Prepared;
            signature.signature.clear();
        }

        Ok(protected_raw)
    }

    /// Stores externally produced signature bytes on this message.
    ///
    /// The number and order must match the signatures passed to
    /// [`prepare_signatures`](Self::prepare_signatures) or
    /// [`prepare_detached_signatures`](Self::prepare_detached_signatures).
    pub fn set_signatures<I, S>(&mut self, signatures: I) -> Result<(), Error>
    where
        I: IntoIterator<Item = S>,
        S: Into<Vec<u8>>,
    {
        if let util::OperationState::Awaiting(inputs) = &self.state {
            inputs.check(self)?;
        }
        let signatures = signatures.into_iter().map(Into::into).collect::<Vec<_>>();
        if signatures.is_empty() {
            return Err(Error::Custom(
                "SignMessage requires at least one signature".into(),
            ));
        }
        if signatures.len() != self.signatures.len() {
            return Err(Error::Custom(format!(
                "signature count mismatch, message has {}, got {}",
                self.signatures.len(),
                signatures.len()
            )));
        }
        // Check every slot before replacing any signature in the batch.
        let raw_updates = self
            .signatures
            .iter()
            .map(|slot| {
                util::protected_raw_for_result(
                    &slot.protected,
                    &slot.unprotected,
                    &slot.protected_raw,
                    &slot.state,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        util::sync_protected_raw(
            &self.protected,
            &self.unprotected,
            &mut self.protected_raw,
            &self.state,
        )?;
        for ((slot, signature), raw) in self.signatures.iter_mut().zip(signatures).zip(raw_updates)
        {
            if let Some(raw) = raw {
                slot.protected_raw = raw;
            }
            slot.signature = signature;
            slot.state = util::OperationState::Complete;
        }
        self.state = util::OperationState::Complete;
        Ok(())
    }

    /// Signs the message with each signer, producing one [`Signature`] per signer.
    pub fn sign(
        &mut self,
        signers: &[&dyn Signer],
        external_aad: Option<&[u8]>,
    ) -> Result<(), Error> {
        self.sign_with_payload(signers, None, external_aad.unwrap_or(&[]))
    }

    /// Signs a detached payload with each signer.
    ///
    /// The message's on-the-wire payload is set to `nil`; `detached_payload`
    /// is used only in each `Sig_structure`.
    pub fn sign_detached(
        &mut self,
        signers: &[&dyn Signer],
        detached_payload: &[u8],
        external_aad: Option<&[u8]>,
    ) -> Result<(), Error> {
        self.sign_with_payload(signers, Some(detached_payload), external_aad.unwrap_or(&[]))?;
        self.payload = None;
        Ok(())
    }

    fn sign_with_payload(
        &mut self,
        signers: &[&dyn Signer],
        detached_payload: Option<&[u8]>,
        external_aad: &[u8],
    ) -> Result<(), Error> {
        if signers.is_empty() {
            return Err(Error::Custom(
                "SignMessage requires at least one signer".into(),
            ));
        }
        let mut signatures = signers
            .iter()
            .map(|signer| Signature::with_alg_kid(signer.alg(), signer.kid()))
            .collect::<Vec<_>>();
        let raw = self.prepare_signature_headers(&mut signatures)?;
        let payload = match detached_payload {
            Some(payload) => payload,
            None => util::require_embedded_payload(&self.payload, "SignMessage::sign")?,
        };
        for (signer, slot) in signers.iter().zip(&mut signatures) {
            let input = Self::to_be_signed(&raw, &slot.protected_raw, external_aad, payload)?;
            slot.signature = signer.sign(&input)?;
            slot.state = util::OperationState::Complete;
        }
        self.protected_raw = raw;
        self.signatures = signatures;
        self.state = util::OperationState::Complete;
        Ok(())
    }

    /// Signs and encodes the message to tagged COSE_Sign bytes.
    pub fn sign_and_encode(
        &mut self,
        signers: &[&dyn Signer],
        external_aad: Option<&[u8]>,
    ) -> Result<Vec<u8>, Error> {
        self.sign(signers, external_aad)?;
        self.to_vec()
    }

    /// Signs a detached payload and encodes the message to tagged COSE_Sign bytes.
    pub fn sign_detached_and_encode(
        &mut self,
        signers: &[&dyn Signer],
        detached_payload: &[u8],
        external_aad: Option<&[u8]>,
    ) -> Result<Vec<u8>, Error> {
        self.sign_detached(signers, detached_payload, external_aad)?;
        self.to_vec()
    }

    /// Encodes a signed message to tagged COSE_Sign bytes.
    pub fn to_vec(&self) -> Result<Vec<u8>, Error> {
        self.encode(tag::SIGN_PREFIX)
    }

    /// Encodes this tagged COSE_Sign as a CWT (`61(98(...))`).
    pub fn to_cwt_vec(&self) -> Result<Vec<u8>, Error> {
        self.encode(tag::CWT_SIGN_PREFIX)
    }

    /// Encodes a signed message to canonical COSE_Sign bytes without the CBOR tag.
    pub fn to_untagged_vec(&self) -> Result<Vec<u8>, Error> {
        self.encode(&[])
    }

    /// Serializes the wire array borrowing this message's buffers.
    fn encode(&self, prefix: &[u8]) -> Result<Vec<u8>, Error> {
        self.state
            .require_complete("SignMessage must be signed before encoding")?;
        if self.signatures.is_empty() {
            return Err(Error::Custom("SignMessage has no signatures".into()));
        }
        validate_layer(&self.protected, &self.unprotected, &self.protected_raw)?;
        for sig in &self.signatures {
            sig.validate_complete()?;
        }
        let unprotected = util::header_raw(&self.unprotected)?;
        let signatures = util::canonical_raw(&SignaturesRef(&self.signatures))?;
        util::encode_prefixed(
            prefix,
            &(
                serde_bytes::Bytes::new(&self.protected_raw),
                &unprotected,
                self.payload.as_deref().map(serde_bytes::Bytes::new),
                &signatures,
            ),
        )
    }

    /// Decodes a COSE_Sign message (tagged or untagged) without verifying it.
    pub fn from_slice(data: &[u8]) -> Result<Self, Error> {
        let body = tag::message_body(data, Self::TAG)?;
        let wire: SignWire = cbor2::from_slice(body)?;
        if wire.signatures.is_empty() {
            return Err(Error::Custom("SignMessage has no signatures".into()));
        }
        let protected = decode_protected(&wire.protected)?;
        validate_header_buckets(&protected, &wire.unprotected)?;
        let mut signatures = Vec::with_capacity(wire.signatures.len());
        for sw in wire.signatures {
            let sig_protected = decode_protected(&sw.protected)?;
            validate_header_buckets(&sig_protected, &sw.unprotected)?;
            signatures.push(Signature {
                protected: sig_protected,
                unprotected: sw.unprotected,
                signature: sw.signature,
                protected_raw: sw.protected,
                state: util::OperationState::Complete,
            });
        }
        Ok(SignMessage {
            protected,
            unprotected: wire.unprotected,
            payload: wire.payload,
            signatures,
            protected_raw: wire.protected,
            state: util::OperationState::Complete,
        })
    }

    /// Verifies every signature: each must validate with at least one
    /// candidate verifier. A matching `kid` ranks a candidate first but is not
    /// treated as a unique identity.
    pub fn verify(
        &self,
        verifiers: &[&dyn Verifier],
        external_aad: Option<&[u8]>,
    ) -> Result<(), Error> {
        let payload = util::require_embedded_payload(&self.payload, "SignMessage::verify")?;
        self.verify_payload(verifiers, payload, external_aad.unwrap_or(&[]))
    }

    /// Verifies every signature over a detached payload.
    pub fn verify_detached(
        &self,
        verifiers: &[&dyn Verifier],
        detached_payload: &[u8],
        external_aad: Option<&[u8]>,
    ) -> Result<(), Error> {
        if self.payload.is_some() {
            return Err(Error::Custom(
                "SignMessage carries an embedded payload; use verify".into(),
            ));
        }
        self.verify_payload(verifiers, detached_payload, external_aad.unwrap_or(&[]))
    }

    fn verify_payload(
        &self,
        verifiers: &[&dyn Verifier],
        payload: &[u8],
        external_aad: &[u8],
    ) -> Result<(), Error> {
        self.state
            .require_complete("SignMessage must be decoded before verifying")?;
        if verifiers.is_empty() {
            return Err(Error::Custom(
                "SignMessage requires at least one verifier".into(),
            ));
        }
        if self.signatures.is_empty() {
            return Err(Error::Custom("SignMessage has no signatures".into()));
        }
        validate_layer(&self.protected, &self.unprotected, &self.protected_raw)?;

        for sig in &self.signatures {
            sig.validate_complete()?;
            let kid = sig.kid()?;
            let tbs = Self::to_be_signed(
                &self.protected_raw,
                &sig.protected_raw,
                external_aad,
                payload,
            )?;
            let mut matched_kid = false;
            let mut last_error = None;
            let mut verified = false;
            'candidates: for rank in 0..=1 {
                for verifier in verifiers
                    .iter()
                    .filter(|verifier| util::kid_match_rank(kid, verifier.kid()) == Some(rank))
                {
                    matched_kid = true;
                    if let Err(err) = self
                        .protected
                        .ensure_crit_understood(verifier.understood_critical_headers())
                        .and_then(|_| {
                            sig.protected
                                .ensure_crit_understood(verifier.understood_critical_headers())
                        })
                    {
                        last_error = Some(err);
                        continue;
                    }
                    if let Err(err) =
                        util::check_protected_alg(&sig.protected, &sig.unprotected, verifier.alg())
                    {
                        last_error = Some(err);
                        continue;
                    }
                    match verifier.verify(&tbs, &sig.signature) {
                        Ok(()) => {
                            verified = true;
                            break 'candidates;
                        }
                        Err(err) => last_error = Some(err),
                    }
                }
            }
            if !matched_kid {
                return Err(Error::verify("no verifier for signature kid"));
            }
            if !verified {
                return Err(last_error.unwrap_or_else(|| Error::verify("signature mismatch")));
            }
        }
        Ok(())
    }

    /// Decodes and verifies a COSE_Sign message in one step.
    pub fn verify_and_decode(
        verifiers: &[&dyn Verifier],
        data: &[u8],
        external_aad: Option<&[u8]>,
    ) -> Result<Self, Error> {
        let msg = Self::from_slice(data)?;
        msg.verify(verifiers, external_aad)?;
        Ok(msg)
    }

    /// Decodes and verifies a detached-payload COSE_Sign message in one step.
    pub fn verify_detached_and_decode(
        verifiers: &[&dyn Verifier],
        data: &[u8],
        detached_payload: &[u8],
        external_aad: Option<&[u8]>,
    ) -> Result<Self, Error> {
        let msg = Self::from_slice(data)?;
        msg.verify_detached(verifiers, detached_payload, external_aad)?;
        Ok(msg)
    }

    /// Returns the body protected-header bytes used in signature structures.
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

    /// The on-the-wire CBOR tag for COSE_Sign.
    pub const TAG: u64 = iana::CBORTagCOSESign;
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
        assert_cbor_shape::<SignatureWire>(None, true);
        assert_cbor_shape::<SignWire>(Some(iana::CBORTagCOSESign), true);
    }
}
