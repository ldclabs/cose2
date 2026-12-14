//! COSE_Sign: signing with one or more signers (RFC 9052 §4.1).

use cbor2::Cbor;

use crate::{
    header::{
        decode_protected, encode_protected_unchecked, validate_header_buckets, validate_layer,
    },
    iana,
    map::write_head,
    tag, util, Error, Header, Label, Signer, Verifier,
};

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

    fn kid(&self) -> Result<Option<&[u8]>, Error> {
        util::header_bytes(&self.protected, &self.unprotected, iana::HeaderParameterKid)
    }

    /// Returns the raw signature bytes.
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }

    /// Returns the protected-header bytes used in this signature structure.
    pub fn protected_raw(&self) -> &[u8] {
        &self.protected_raw
    }

    fn validate_complete(&self, recheck_headers: bool) -> Result<(), Error> {
        self.state.require_complete("COSE_Signature is unsigned")?;
        if recheck_headers {
            validate_layer(&self.protected, &self.unprotected, &self.protected_raw)?;
        }
        Ok(())
    }

    fn write_canonical_to(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        write_head(out, 4, 3);
        util::write_bstr(out, &self.protected_raw);
        self.unprotected.write_canonical_unchecked(out)?;
        util::write_bstr(out, &self.signature);
        Ok(())
    }

    /// Stores externally produced signature bytes on this signature.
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
    pub fn to_be_signed(
        body_protected: &[u8],
        sign_protected: &[u8],
        external_aad: &[u8],
        payload: &[u8],
    ) -> Result<Vec<u8>, Error> {
        util::encode_structure(
            "Signature",
            &[body_protected, sign_protected, external_aad, payload],
        )
    }

    /// Prepares this embedded-payload message for external signatures.
    pub fn prepare_signatures(
        &mut self,
        signatures: Vec<Signature>,
        external_aad: Option<&[u8]>,
    ) -> Result<Vec<Vec<u8>>, Error> {
        self.prepare_external_signatures(signatures, None, external_aad)
    }

    /// Prepares this detached-payload message for external signatures.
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
        let protected_raw = encode_protected_unchecked(&self.protected)?;
        for signature in signatures {
            validate_header_buckets(&signature.protected, &signature.unprotected)?;
            signature.protected_raw = encode_protected_unchecked(&signature.protected)?;
            signature.state = util::OperationState::Prepared;
            signature.signature.clear();
        }
        Ok(protected_raw)
    }

    /// Stores externally produced signature bytes on this message.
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
        self.encode(tag::SIGN_PREFIX, false)
    }

    /// Signs a detached payload and encodes the message to tagged COSE_Sign bytes.
    pub fn sign_detached_and_encode(
        &mut self,
        signers: &[&dyn Signer],
        detached_payload: &[u8],
        external_aad: Option<&[u8]>,
    ) -> Result<Vec<u8>, Error> {
        self.sign_detached(signers, detached_payload, external_aad)?;
        self.encode(tag::SIGN_PREFIX, false)
    }

    util::impl_cose_encoding_methods!(
        iana::CBORTagCOSESign,
        tag::SIGN_PREFIX,
        tag::CWT_SIGN_PREFIX
    );

    fn encode(&self, prefix: &[u8], recheck: bool) -> Result<Vec<u8>, Error> {
        self.state
            .require_complete("SignMessage must be signed before encoding")?;
        if self.signatures.is_empty() {
            return Err(Error::Custom("SignMessage has no signatures".into()));
        }
        if recheck {
            validate_layer(&self.protected, &self.unprotected, &self.protected_raw)?;
        }
        for sig in &self.signatures {
            sig.validate_complete(recheck)?;
        }
        let mut out = util::begin_message_array(
            prefix,
            4,
            &self.protected_raw,
            &self.unprotected,
            self.payload.as_deref(),
            self.signatures.len().saturating_mul(80) + 1,
        )?;
        write_head(&mut out, 4, self.signatures.len() as u64);
        for sig in &self.signatures {
            sig.write_canonical_to(&mut out)?;
        }
        Ok(out)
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

    /// Verifies every signature: each must validate with at least one candidate verifier.
    pub fn verify(
        &self,
        verifiers: &[&dyn Verifier],
        external_aad: Option<&[u8]>,
    ) -> Result<(), Error> {
        let payload = util::require_embedded_payload(&self.payload, "SignMessage::verify")?;
        self.verify_payload(verifiers, payload, external_aad.unwrap_or(&[]), true)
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
        self.verify_payload(
            verifiers,
            detached_payload,
            external_aad.unwrap_or(&[]),
            true,
        )
    }

    fn verify_payload(
        &self,
        verifiers: &[&dyn Verifier],
        payload: &[u8],
        external_aad: &[u8],
        recheck: bool,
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
        if recheck {
            validate_layer(&self.protected, &self.unprotected, &self.protected_raw)?;
        }

        for sig in &self.signatures {
            sig.validate_complete(recheck)?;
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
                    let crit = verifier.understood_critical_headers();
                    if let Err(err) = self
                        .protected
                        .ensure_crit_understood(crit)
                        .and_then(|_| sig.protected.ensure_crit_understood(crit))
                        .and_then(|_| {
                            util::check_protected_alg(
                                &sig.protected,
                                &sig.unprotected,
                                verifier.alg(),
                            )
                        })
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
        let payload = util::require_embedded_payload(&msg.payload, "SignMessage::verify")?;
        msg.verify_payload(verifiers, payload, external_aad.unwrap_or(&[]), false)?;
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
        if msg.payload.is_some() {
            return Err(Error::Custom(
                "SignMessage carries an embedded payload; use verify".into(),
            ));
        }
        msg.verify_payload(
            verifiers,
            detached_payload,
            external_aad.unwrap_or(&[]),
            false,
        )?;
        Ok(msg)
    }

    util::impl_hash_envelope_method!();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_metadata_declares_tagged_array_shape() {
        assert_eq!(SignatureWire::TAG, None);
        const { assert!(SignatureWire::ARRAY) };
        assert_eq!(SignWire::TAG, Some(iana::CBORTagCOSESign));
        const { assert!(SignWire::ARRAY) };
    }
}
