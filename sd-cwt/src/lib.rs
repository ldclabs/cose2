//! Selective Disclosure CBOR Web Token helpers.
//!
//! This crate implements the SD-CWT disclosure and redaction mechanics from
//! `draft-ietf-spice-sd-cwt-08` on top of [`cose2`]. It deliberately reuses
//! `cose2` for COSE signing, verification and header storage; the APIs here
//! cover SD-CWT-specific header parameters, salted disclosures, redacted claim
//! markers, AEAD-encrypted disclosure wire structures, and restoration of a
//! presented claims set. [`SdCwtValidator`] and
//! [`verify_validate_and_restore_sd_cwt`] enforce draft-08 structure and
//! configurable resource limits.
//!
//! # Security
//!
//! This crate implements only the disclosure/redaction mechanics. Two
//! independent checks remain the application's responsibility:
//!
//! 1. **Issuer signature.** The restore helpers never verify COSE signatures.
//!    A Verifier must decode and verify the signature of the wire bytes it
//!    received (e.g. with [`cose2::Sign1Message::verify_and_decode`]) before
//!    calling any restore helper, and must not reuse a struct it did not
//!    verify itself.
//! 2. **Holder binding.** `sd_claims` lives in the *unprotected* header, so
//!    the issuer's signature does not cover which disclosures are presented.
//!    A presentation is bound to the holder and transaction with a Key
//!    Binding Token (`kcwt`, header parameter 13, [`HEADER_KCWT`]): a CWT
//!    signed with the holder's `cnf` key over the verifier's audience,
//!    `cnonce` and issuance time. This crate does not yet implement KBT
//!    issuance or verification; until the application performs that check, a
//!    captured presentation can be replayed by anyone.

use std::collections::HashSet;

use cbor2::{Simple, Value};
use cose2::{Error, Header, Label};

mod disclosure;
mod issuance;
mod restore;
mod validation;

pub use disclosure::{
    default_hasher_for_sd_alg, disclosures_from_unprotected,
    disclosures_from_unprotected_with_limits, set_disclosures, Disclosure, DisclosureKind,
    DisclosureSet, RedactionHasher, Sha256RedactionHasher,
};
pub use issuance::{
    issue_from_preissuance, issue_from_preissuance_with_limits, IssueResult, SaltGenerator,
};
pub use restore::{
    restore, restore_for_holder, restore_for_verifier, restore_payload_from_message,
    restore_payload_with_disclosures, restore_payload_with_disclosures_and_limits,
    restore_with_limits, RestoreMode, RestoreReport,
};
pub use validation::{
    verify_and_decode_sd_cwt, verify_validate_and_restore_sd_cwt, SdCwtValidationOptions,
    SdCwtValidator,
};

/// COSE header parameter `sd_claims`.
pub const HEADER_SD_CLAIMS: i64 = cose2::iana::HeaderParameterSdClaims;
/// COSE header parameter `sd_alg`.
pub const HEADER_SD_ALG: i64 = cose2::iana::HeaderParameterSdAlg;
/// COSE header parameter `sd_aead_encrypted_claims`.
pub const HEADER_SD_AEAD_ENCRYPTED_CLAIMS: i64 = cose2::iana::HeaderParameterSdAeadEncryptedClaims;
/// COSE header parameter `sd_aead`.
pub const HEADER_SD_AEAD: i64 = cose2::iana::HeaderParameterSdAead;
/// COSE header parameter `kcwt` used by Key Binding Tokens.
pub const HEADER_KCWT: i64 = cose2::iana::HeaderParameterKcwt;
/// COSE header parameter `CWT_Claims`.
pub const HEADER_CWT_CLAIMS: i64 = cose2::iana::HeaderParameterCwtClaims;
/// COSE header parameter `typ`.
pub const HEADER_TYP: i64 = cose2::iana::HeaderParameterTyp;

/// CoAP content-format number for `application/sd-cwt`.
pub const CONTENT_FORMAT_SD_CWT: i64 = 293;
/// CoAP content-format number for `application/kb+cwt`.
pub const CONTENT_FORMAT_KB_CWT: i64 = 294;

/// SD-CWT `vct` CWT claim key.
pub const CWT_CLAIM_VCT: i64 = 11;
/// SD-CWT `cnonce` CWT claim key.
pub const CWT_CLAIM_CNONCE: i64 = 39;

/// The CBOR simple value used as the `redacted_claim_keys` map key.
pub const REDACTED_CLAIM_KEYS_SIMPLE: u8 = 59;
/// The CBOR tag used for redacted array elements.
pub const REDACTED_ELEMENT_TAG: u64 = 60;
/// The CBOR tag used in pre-issuance maps to mark a key or element for redaction.
pub const TO_BE_REDACTED_TAG: u64 = 58;
/// The CBOR tag used in pre-issuance maps to request decoys.
pub const TO_BE_DECOY_TAG: u64 = 62;

/// The COSE algorithm identifier for SHA-256.
pub const ALG_SHA_256: i64 = cose2::iana::AlgorithmSHA_256;

/// Returns the SD-CWT `redacted_claim_keys` map label, `simple(59)`.
pub fn redacted_claim_keys_label() -> Value {
    Value::Simple(Simple::new(REDACTED_CLAIM_KEYS_SIMPLE).expect("59 is a valid CBOR simple value"))
}

/// Returns true when `value` is the SD-CWT `redacted_claim_keys` map label.
pub fn is_redacted_claim_keys_label(value: &Value) -> bool {
    matches!(
        value,
        Value::Simple(simple) if simple.value() == REDACTED_CLAIM_KEYS_SIMPLE
    )
}

/// Wraps a redacted array-element hash as CBOR tag 60.
pub fn redacted_element(hash: impl Into<Vec<u8>>) -> Value {
    Value::Tag(REDACTED_ELEMENT_TAG, Box::new(Value::Bytes(hash.into())))
}

/// Reads the `sd_alg` protected header parameter.
pub fn sd_alg(protected: &Header) -> Result<Option<i64>, Error> {
    protected.get_i64(HEADER_SD_ALG)
}

/// Sets the `sd_alg` protected header parameter.
pub fn set_sd_alg(protected: &mut Header, alg: i64) -> &mut Header {
    protected.insert(HEADER_SD_ALG, alg);
    protected
}

/// Sets the SD-CWT content type (`typ`) header to `application/sd-cwt` (293).
pub fn set_sd_cwt_typ(protected: &mut Header) -> &mut Header {
    protected.insert(HEADER_TYP, CONTENT_FORMAT_SD_CWT);
    protected
}

/// Sets the Key Binding Token content type (`typ`) header to `application/kb+cwt` (294).
pub fn set_kb_cwt_typ(protected: &mut Header) -> &mut Header {
    protected.insert(HEADER_TYP, CONTENT_FORMAT_KB_CWT);
    protected
}

/// Reads the `sd_aead` protected header parameter.
pub fn sd_aead(protected: &Header) -> Result<Option<u16>, Error> {
    match protected.get_i64(HEADER_SD_AEAD)? {
        None => Ok(None),
        Some(value) => u16::try_from(value)
            .map(Some)
            .map_err(|_| Error::UnexpectedType("sd_aead must be a uint .size 2".into())),
    }
}

/// Sets the `sd_aead` protected header parameter.
pub fn set_sd_aead(protected: &mut Header, alg: u16) -> &mut Header {
    protected.insert(HEADER_SD_AEAD, i64::from(alg));
    protected
}

/// AEAD encrypted disclosure key context.
#[derive(Clone, Debug, PartialEq)]
pub enum AeadKeyContext {
    /// Unsigned integer key context.
    Uint(u64),
    /// Text key context.
    Text(String),
    /// COSE key thumbprint key context.
    Thumbprint(Vec<u8>),
}

/// One `sd_aead_encrypted_claims` entry.
#[derive(Clone, Debug, PartialEq)]
pub struct AeadEncryptedDisclosure {
    /// Nonce of N_MIN octets for the selected AEAD.
    pub nonce: Vec<u8>,
    /// Ciphertext output for one bstr-encoded Salted Disclosed Claim.
    pub ciphertext: Vec<u8>,
    /// AEAD authentication tag.
    pub tag: Vec<u8>,
    /// Optional context used by profiles to select the correct AEAD key.
    pub key_context: Option<AeadKeyContext>,
}

impl AeadEncryptedDisclosure {
    /// Converts this encrypted disclosure to its CBOR array value.
    pub fn to_value(&self) -> Value {
        let mut values = vec![
            Value::Bytes(self.nonce.clone()),
            Value::Bytes(self.ciphertext.clone()),
            Value::Bytes(self.tag.clone()),
        ];
        if let Some(context) = &self.key_context {
            values.push(match context {
                AeadKeyContext::Uint(value) => Value::from(*value),
                AeadKeyContext::Text(value) => Value::Text(value.clone()),
                AeadKeyContext::Thumbprint(value) => Value::Bytes(value.clone()),
            });
        }
        Value::Array(values)
    }

    /// Decodes one encrypted disclosure from its CBOR array value.
    pub fn from_value(value: &Value) -> Result<Self, Error> {
        let Value::Array(items) = value else {
            return Err(Error::UnexpectedType(
                "AEAD encrypted disclosure must be an array".into(),
            ));
        };
        Self::from_fields(items)
    }

    fn from_fields(items: &[Value]) -> Result<Self, Error> {
        if !(3..=4).contains(&items.len()) {
            return Err(Error::custom(
                "AEAD encrypted disclosure must have 3 or 4 elements",
            ));
        }

        let nonce = expect_bytes(&items[0], "AEAD nonce")?;
        let ciphertext = expect_bytes(&items[1], "AEAD ciphertext")?;
        let tag = expect_bytes(&items[2], "AEAD tag")?;
        if nonce.is_empty() {
            return Err(Error::custom("AEAD disclosure nonce must not be empty"));
        }
        if ciphertext.is_empty() {
            return Err(Error::custom(
                "AEAD disclosure ciphertext must not be empty",
            ));
        }
        if tag.len() < 16 {
            return Err(Error::custom(
                "AEAD disclosure authentication tag must be at least 16 bytes",
            ));
        }
        let key_context = if items.len() == 4 {
            Some(match &items[3] {
                Value::Integer(value) => {
                    let value = u64::try_from(*value).map_err(|_| {
                        Error::UnexpectedType("AEAD key context uint out of range".into())
                    })?;
                    AeadKeyContext::Uint(value)
                }
                Value::Text(value) => AeadKeyContext::Text(value.clone()),
                Value::Bytes(value) => AeadKeyContext::Thumbprint(value.clone()),
                _ => {
                    return Err(Error::UnexpectedType(
                        "AEAD key context must be uint, text, or bytes".into(),
                    ));
                }
            })
        } else {
            None
        };

        Ok(Self {
            nonce: nonce.to_vec(),
            ciphertext: ciphertext.to_vec(),
            tag: tag.to_vec(),
            key_context,
        })
    }
}

/// Reads `sd_aead_encrypted_claims` from an unprotected header.
pub fn aead_encrypted_disclosures_from_unprotected(
    header: &Header,
) -> Result<Vec<AeadEncryptedDisclosure>, Error> {
    aead_encrypted_disclosures_from_unprotected_with_limits(header, ProcessingLimits::default())
}

/// Reads encrypted disclosures while enforcing explicit resource limits.
pub fn aead_encrypted_disclosures_from_unprotected_with_limits(
    header: &Header,
    limits: ProcessingLimits,
) -> Result<Vec<AeadEncryptedDisclosure>, Error> {
    let Some(value) = header.get(HEADER_SD_AEAD_ENCRYPTED_CLAIMS) else {
        return Ok(Vec::new());
    };
    let Value::Array(items) = value else {
        return Err(Error::UnexpectedType(
            "sd_aead_encrypted_claims must be an array".into(),
        ));
    };
    if items.is_empty() {
        return Err(Error::custom(
            "sd_aead_encrypted_claims must be omitted instead of containing an empty array",
        ));
    }
    if items.len() > limits.max_disclosures {
        return Err(Error::limit(
            "SD-CWT encrypted disclosure",
            limits.max_disclosures,
        ));
    }
    let mut budget = TraversalBudget::new(limits);
    budget.enter(0)?;
    budget.container(items.len())?;
    let mut disclosures = Vec::with_capacity(items.len());
    let mut remaining = limits.max_disclosure_bytes;
    for item in items {
        let Value::Array(fields) = item else {
            return Err(Error::UnexpectedType(
                "AEAD encrypted disclosure must be an array".into(),
            ));
        };
        budget.enter(1)?;
        budget.container(fields.len())?;
        for field in fields {
            budget.enter(2)?;
            let len = match field {
                Value::Text(s) => s.len(),
                Value::Bytes(b) => b.len(),
                _ => 0,
            };
            remaining = remaining.checked_sub(len).ok_or_else(|| {
                Error::limit(
                    "SD-CWT encrypted disclosure bytes",
                    limits.max_disclosure_bytes,
                )
            })?;
        }
        disclosures.push(AeadEncryptedDisclosure::from_fields(fields)?);
    }
    let mut nonces = HashSet::with_capacity(disclosures.len());
    if disclosures
        .iter()
        .any(|disclosure| !nonces.insert(disclosure.nonce.as_slice()))
    {
        return Err(Error::verify(
            "duplicate nonce in SD-CWT encrypted disclosures",
        ));
    }
    Ok(disclosures)
}

/// Writes `sd_aead_encrypted_claims` to an unprotected header.
pub fn set_aead_encrypted_disclosures(
    header: &mut Header,
    disclosures: &[AeadEncryptedDisclosure],
) {
    if disclosures.is_empty() {
        header.remove(HEADER_SD_AEAD_ENCRYPTED_CLAIMS);
        return;
    }

    header.insert(
        HEADER_SD_AEAD_ENCRYPTED_CLAIMS,
        Value::Array(
            disclosures
                .iter()
                .map(AeadEncryptedDisclosure::to_value)
                .collect(),
        ),
    );
}

/// Resource limits applied while issuing or restoring SD-CWT claims.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcessingLimits {
    /// Maximum nesting assembled across the payload and disclosures.
    pub max_depth: usize,
    /// Maximum number of values visited in a processing pass. Comparison of
    /// duplicate claims shares one such budget, including array alignment cells.
    pub max_items: usize,
    /// Maximum number of disclosures accepted in one operation.
    pub max_disclosures: usize,
    /// Maximum combined encoded disclosure size.
    pub max_disclosure_bytes: usize,
    /// Maximum entries in any one map or array.
    pub max_container_entries: usize,
    /// Maximum encoded SD-CWT or payload size accepted by high-level APIs.
    pub max_input_bytes: usize,
}

impl Default for ProcessingLimits {
    fn default() -> Self {
        Self {
            max_depth: 64,
            max_items: 100_000,
            max_disclosures: 4_096,
            max_disclosure_bytes: 4 * 1024 * 1024,
            max_container_entries: 16_384,
            max_input_bytes: 8 * 1024 * 1024,
        }
    }
}

struct TraversalBudget {
    limits: ProcessingLimits,
    pub(crate) visited: usize,
}

impl TraversalBudget {
    fn new(limits: ProcessingLimits) -> Self {
        Self { limits, visited: 0 }
    }

    fn enter(&mut self, depth: usize) -> Result<(), Error> {
        if depth > self.limits.max_depth {
            return Err(Error::limit("SD-CWT nesting", self.limits.max_depth));
        }
        self.consume(1)
    }

    fn consume(&mut self, count: usize) -> Result<(), Error> {
        self.visited = self
            .visited
            .checked_add(count)
            .ok_or_else(|| Error::custom("SD-CWT item count overflow"))?;
        if self.visited > self.limits.max_items {
            return Err(Error::limit("SD-CWT item", self.limits.max_items));
        }
        Ok(())
    }

    fn container(&self, len: usize) -> Result<(), Error> {
        if len > self.limits.max_container_entries {
            Err(Error::limit(
                "SD-CWT container entry",
                self.limits.max_container_entries,
            ))
        } else {
            Ok(())
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum MapKeyRef<'a> {
    Int(i128),
    Text(&'a str),
}

impl<'a> MapKeyRef<'a> {
    pub(crate) fn from_claim_value(value: &'a Value) -> Result<Self, Error> {
        match value {
            Value::Integer(value) => i64::try_from(*value)
                .map(|i| Self::Int(i128::from(i)))
                .map_err(|_| Error::UnexpectedType("claim key integer out of range".into())),
            Value::Text(value) if (1..=255).contains(&value.len()) => Ok(Self::Text(value)),
            Value::Text(_) => Err(Error::UnexpectedType(
                "SD-CWT text claim keys must contain 1 to 255 octets".into(),
            )),
            _ => Err(Error::UnexpectedType(
                "disclosed claim key must be an integer or text string".into(),
            )),
        }
    }

    pub(crate) fn from_safe_value(value: &'a Value) -> Result<Self, Error> {
        match value {
            Value::Integer(value) => Ok(Self::Int(i128::from(*value))),
            Value::Text(value) if (1..=255).contains(&value.len()) => Ok(Self::Text(value)),
            Value::Text(_) => Err(Error::UnexpectedType(
                "SD-CWT text map keys must contain 1 to 255 octets".into(),
            )),
            _ => Err(Error::UnexpectedType(
                "SD-CWT safe-map keys must be integers or text strings".into(),
            )),
        }
    }

    pub(crate) fn from_label(label: &'a Label) -> Self {
        match label {
            Label::Int(i) => Self::Int(i128::from(*i)),
            Label::Text(s) => Self::Text(s),
        }
    }

    pub(crate) fn to_claim_label(self) -> Label {
        match self {
            Self::Int(i) => Label::Int(i64::try_from(i).expect("claim key int validated to i64")),
            Self::Text(s) => Label::Text(s.to_owned()),
        }
    }
}

pub(crate) fn key_matches_ref(value: &Value, target: MapKeyRef<'_>) -> bool {
    match (value, target) {
        (Value::Integer(a), MapKeyRef::Int(b)) => i128::from(*a) == b,
        (Value::Text(a), MapKeyRef::Text(b)) => a == b,
        _ => false,
    }
}

#[derive(Default)]
pub(crate) struct SortedIntGate {
    max_int: Option<i128>,
    unsorted: bool,
}

impl SortedIntGate {
    pub(crate) fn try_accept(&mut self, key: MapKeyRef<'_>) -> Option<bool> {
        if self.unsorted {
            return None;
        }
        if let MapKeyRef::Int(n) = key {
            if self.max_int.is_none_or(|prev| n > prev) {
                self.max_int = Some(n);
                return Some(true);
            }
            if self.max_int == Some(n) {
                return Some(false);
            }
        }
        self.unsorted = true;
        None
    }
}

fn label_from_value(value: &Value) -> Result<Label, Error> {
    MapKeyRef::from_claim_value(value).map(MapKeyRef::to_claim_label)
}

pub(crate) fn decode_definite_cbor(data: &[u8], limits: ProcessingLimits) -> Result<Value, Error> {
    cose2::validate_cbor(data, validation::definite_cbor_limits(limits))?;
    // The strict pass counts from zero. An empty container at max_depth
    // still needs one slot in the cbor2 deserializer.
    cbor2::de::Deserializer::from_slice_with_recursion_limit(
        data,
        limits.max_depth.saturating_add(1),
    )
    .into_iter::<Value>()
    .next()
    .ok_or_else(|| Error::Cbor("unexpected end of CBOR".into()))?
    .map_err(Error::from)
}

pub(crate) fn decode_payload_claims_map(
    message: &cose2::Sign1Message,
    limits: ProcessingLimits,
) -> Result<Value, Error> {
    let payload = message
        .payload
        .as_deref()
        .ok_or_else(|| Error::custom("SD-CWT message must carry an embedded payload"))?;
    if payload.len() > limits.max_input_bytes {
        return Err(Error::limit("SD-CWT payload bytes", limits.max_input_bytes));
    }
    let value = decode_definite_cbor(payload, limits)?;
    if !matches!(value, Value::Map(_)) {
        return Err(Error::UnexpectedType(
            "SD-CWT payload must be a claims map".into(),
        ));
    }
    Ok(value)
}

fn expect_bytes<'a>(value: &'a Value, name: &str) -> Result<&'a [u8], Error> {
    match value {
        Value::Bytes(bytes) => Ok(bytes),
        _ => Err(Error::UnexpectedType(format!("{name} must be bytes"))),
    }
}

fn expect_owned_bytes(value: Value, name: &str) -> Result<Vec<u8>, Error> {
    match value {
        Value::Bytes(bytes) => Ok(bytes),
        _ => Err(Error::UnexpectedType(name.into())),
    }
}

#[cfg(test)]
mod tests;
