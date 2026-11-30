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

    /// Replaces the RFC 9995 Hash Envelope parameters in a protected header.
    /// Omitted optional parameters are removed from the header.
    ///
    /// Checks the hash identifier against this crate's registered COSE hash
    /// algorithms. An optional parameter listed in `crit` must be supplied.
    pub fn apply_to_protected(&self, protected: &mut Header) -> Result<(), Error> {
        validate_hash_alg(self.hash_alg)?;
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
        if let Some(crit) = protected.crit()? {
            if (self.preimage_content_type.is_none()
                && crit.contains(&iana::HeaderParameterPreimageContentType.into()))
                || (self.payload_location.is_none()
                    && crit.contains(&iana::HeaderParameterPayloadLocation.into()))
            {
                return Err(Error::custom(
                    "cannot remove a critical Hash Envelope parameter",
                ));
            }
        }
        protected.set_payload_hash_alg(self.hash_alg);
        if let Some(content_type) = &self.preimage_content_type {
            protected.set_preimage_content_type(content_type.clone());
        } else {
            protected.remove(iana::HeaderParameterPreimageContentType);
        }
        if let Some(location) = &self.payload_location {
            protected.set_payload_location(location.clone());
        } else {
            protected.remove(iana::HeaderParameterPayloadLocation);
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
    ///
    /// Returns an error for a hash identifier outside this crate's COSE hash
    /// registry. [`Header::payload_hash_alg`] exposes the raw identifier.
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
        validate_hash_alg(hash_alg)?;
        let preimage_content_type = protected.preimage_content_type()?;
        let payload_location = protected.payload_location()?.map(ToOwned::to_owned);

        Ok(Self {
            hash_alg,
            preimage_content_type,
            payload_location,
        })
    }
}

fn validate_hash_alg(alg: i64) -> Result<(), Error> {
    match alg {
        iana::AlgorithmSHA_1
        | iana::AlgorithmSHA_256_64
        | iana::AlgorithmSHA_256
        | iana::AlgorithmSHA_512_256
        | iana::AlgorithmSHA_384
        | iana::AlgorithmSHA_512
        | iana::AlgorithmSHAKE128
        | iana::AlgorithmSHAKE256
        | iana::AlgorithmTurboSHAKE128
        | iana::AlgorithmTurboSHAKE256
        | iana::AlgorithmKT128
        | iana::AlgorithmKT256 => Ok(()),
        _ => Err(Error::custom(format!(
            "unsupported COSE Hash Envelope hash algorithm {alg}"
        ))),
    }
}
