//! COSE Hash Envelope helpers (RFC 9995).
//!
//! A COSE Hash Envelope signals that a `COSE_Sign1`, `COSE_Sign`, `COSE_Mac0`,
//! or `COSE_Mac` payload carries the digest of a preimage rather than the raw
//! preimage itself. Pure post-quantum signature schemes such as ML-DSA
//! (RFC 9964) do not define algorithm-level pre-hash modes in COSE; RFC 9995
//! provides the standard COSE-layer mechanism for signing large or remote
//! content by digest.

use crate::{iana, ContentType, Error, Header};

/// Validated COSE Hash Envelope protected header metadata (RFC 9995 §3–4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashEnvelope {
    /// Registered COSE hash algorithm identifier (`payload-hash-alg`, label 258).
    pub hash_alg: i64,
    /// Optional content format of the hashed preimage (`preimage-content-type`, label 259).
    pub preimage_content_type: Option<ContentType>,
    /// Optional string or URI location hint for the preimage (`payload-location`, label 260).
    pub payload_location: Option<String>,
}

impl HashEnvelope {
    /// Creates a Hash Envelope descriptor for the given COSE hash algorithm.
    pub fn new(hash_alg: i64) -> Self {
        Self {
            hash_alg,
            preimage_content_type: None,
            payload_location: None,
        }
    }

    /// Sets `preimage-content-type` (label 259).
    pub fn with_preimage_content_type(mut self, content_type: impl Into<ContentType>) -> Self {
        self.preimage_content_type = Some(content_type.into());
        self
    }

    /// Sets `payload-location` (label 260).
    pub fn with_payload_location(mut self, location: impl Into<String>) -> Self {
        self.payload_location = Some(location.into());
        self
    }

    /// Writes the RFC 9995 Hash Envelope parameters into a protected header.
    ///
    /// Rejects protected headers that already carry `content type` (label 3),
    /// which RFC 9995 §4 forbids in Hash Envelopes.
    pub fn apply_to_protected(&self, protected: &mut Header) -> Result<(), Error> {
        if protected.contains_key(iana::HeaderParameterContentType) {
            return Err(Error::Custom(
                "COSE Hash Envelope must not carry content type (label 3)".into(),
            ));
        }
        if let Some(ContentType::Text(value)) = &self.preimage_content_type {
            if !crate::header::valid_content_type_text(value) {
                return Err(Error::UnexpectedType(
                    "preimage-content-type must contain a valid media type and parameters without surrounding whitespace"
                        .into(),
                ));
            }
        }
        protected.set_payload_hash_alg(self.hash_alg);
        if let Some(content_type) = &self.preimage_content_type {
            protected.set_preimage_content_type(content_type.clone());
        }
        if let Some(location) = &self.payload_location {
            protected.set_payload_location(location.clone());
        }
        Ok(())
    }

    /// Extracts and validates RFC 9995 Hash Envelope parameters from a message's
    /// protected and unprotected header buckets.
    ///
    /// Enforces RFC 9995 §4:
    /// - `payload-hash-alg` (258) MUST be in `protected` and MUST NOT be in `unprotected`.
    /// - `preimage-content-type` (259) and `payload-location` (260) MUST NOT be in `unprotected`.
    /// - `content type` (3) MUST NOT be in either `protected` or `unprotected`.
    pub fn from_headers(protected: &Header, unprotected: &Header) -> Result<Self, Error> {
        for (label, name) in [
            (iana::HeaderParameterPayloadHashAlg, "payload-hash-alg"),
            (
                iana::HeaderParameterPreimageContentType,
                "preimage-content-type",
            ),
            (iana::HeaderParameterPayloadLocation, "payload-location"),
        ] {
            if unprotected.contains_key(label) {
                return Err(Error::Custom(format!(
                    "COSE Hash Envelope header {name} (label {label}) must be protected"
                )));
            }
        }

        if protected.contains_key(iana::HeaderParameterContentType)
            || unprotected.contains_key(iana::HeaderParameterContentType)
        {
            return Err(Error::Custom(
                "COSE Hash Envelope must not carry content type (label 3)".into(),
            ));
        }

        let hash_alg = protected.payload_hash_alg()?.ok_or_else(|| {
            Error::Custom(
                "COSE Hash Envelope is missing protected payload-hash-alg (label 258)".into(),
            )
        })?;
        let preimage_content_type = protected.preimage_content_type()?;
        let payload_location = protected.payload_location()?.map(ToOwned::to_owned);

        Ok(Self {
            hash_alg,
            preimage_content_type,
            payload_location,
        })
    }
}
