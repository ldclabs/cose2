//! COSE headers.

use std::collections::btree_map;
use std::ops::{Deref, DerefMut};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{iana, CoseMap, CounterSignature, Error, Label, Value};

/// A COSE content type: a CoAP Content-Format number or media-type text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ContentType {
    /// An unsigned CoAP Content-Format number.
    Uint(u16),
    /// A media-type string.
    Text(String),
}

impl From<u16> for ContentType {
    fn from(value: u16) -> Self {
        Self::Uint(value)
    }
}

impl From<u8> for ContentType {
    fn from(value: u8) -> Self {
        Self::Uint(u16::from(value))
    }
}

impl TryFrom<u32> for ContentType {
    type Error = std::num::TryFromIntError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        u16::try_from(value).map(Self::Uint)
    }
}

impl TryFrom<u64> for ContentType {
    type Error = std::num::TryFromIntError;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        u16::try_from(value).map(Self::Uint)
    }
}

impl From<String> for ContentType {
    fn from(value: String) -> Self {
        Self::Text(value)
    }
}

impl From<&str> for ContentType {
    fn from(value: &str) -> Self {
        Self::Text(value.to_owned())
    }
}

/// A COSE `Headers` / `Generic_Headers` map (RFC 9052 §3).
///
/// The underlying representation is a [`CoseMap`], with header-specific
/// accessors for common parameters. It dereferences to `CoseMap` so custom
/// header parameters can still be inserted with raw labels and values.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Header(CoseMap);

impl Header {
    /// Creates an empty header map.
    pub fn new() -> Self {
        Header(CoseMap::new())
    }

    /// Decodes a header map from CBOR bytes.
    pub fn from_slice(data: &[u8]) -> Result<Self, Error> {
        Self::from_slice_with_limits(data, crate::CborLimits::default())
    }

    pub(crate) fn from_slice_with_limits(
        data: &[u8],
        limits: crate::CborLimits,
    ) -> Result<Self, Error> {
        let header = Header(CoseMap::from_slice_with_limits(data, limits)?);
        header.validate_common()?;
        Ok(header)
    }

    pub(crate) fn from_value(value: &Value) -> Result<Self, Error> {
        let header = Header(CoseMap::from_value(value)?);
        header.validate_common()?;
        Ok(header)
    }

    /// Encodes the header map to canonical CBOR bytes.
    pub fn to_vec(&self) -> Result<Vec<u8>, Error> {
        self.validate_common()?;
        self.0.to_vec()
    }

    /// Writes canonical CBOR bytes assuming `validate_common` already succeeded.
    pub(crate) fn write_canonical_unchecked(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        self.0.write_canonical_to(out)
    }

    /// Returns a reference to the underlying map.
    pub fn as_map(&self) -> &CoseMap {
        &self.0
    }

    /// Returns a mutable reference to the underlying map.
    pub fn as_mut_map(&mut self) -> &mut CoseMap {
        &mut self.0
    }

    /// Consumes the header and returns the underlying map.
    pub fn into_map(self) -> CoseMap {
        self.0
    }

    /// Iterates over the `(label, value)` entries in label order.
    pub fn iter(&self) -> btree_map::Iter<'_, Label, Value> {
        self.0.iter()
    }

    /// Returns the algorithm identifier (`alg`, label 1), if present.
    ///
    /// COSE algorithm identifiers are `int / tstr`; this crate represents
    /// that shape with [`Label`].
    pub fn alg(&self) -> Result<Option<Label>, Error> {
        self.0.get_label(iana::HeaderParameterAlg)
    }

    /// Sets the algorithm identifier (`alg`, label 1).
    pub fn set_alg(&mut self, alg: impl Into<Label>) -> &mut Self {
        self.0
            .insert(iana::HeaderParameterAlg, Value::from(alg.into()));
        self
    }

    /// Returns the key identifier (`kid`, label 4), if present.
    pub fn kid(&self) -> Result<Option<&[u8]>, Error> {
        self.0.get_bytes(iana::HeaderParameterKid)
    }

    /// Sets the key identifier (`kid`, label 4).
    pub fn set_kid(&mut self, kid: impl Into<Vec<u8>>) -> &mut Self {
        self.0.insert(iana::HeaderParameterKid, kid.into());
        self
    }

    /// Returns the content type (`content type`, label 3), if present.
    ///
    /// The value is `tstr / uint` (RFC 9052 §3.1); this crate represents that
    /// shape with [`ContentType`].
    pub fn content_type(&self) -> Result<Option<ContentType>, Error> {
        self.content_type_at(iana::HeaderParameterContentType, "content type")
    }

    /// Sets the content type (`content type`, label 3).
    pub fn set_content_type(&mut self, content_type: impl Into<ContentType>) -> &mut Self {
        self.set_content_type_at(iana::HeaderParameterContentType, content_type)
    }

    /// Returns the Hash Envelope payload hash algorithm (`payload-hash-alg`,
    /// label 258, RFC 9995), if present.
    pub fn payload_hash_alg(&self) -> Result<Option<i64>, Error> {
        self.0.get_i64(iana::HeaderParameterPayloadHashAlg)
    }

    /// Sets the Hash Envelope payload hash algorithm (`payload-hash-alg`,
    /// label 258, RFC 9995).
    pub fn set_payload_hash_alg(&mut self, alg: i64) -> &mut Self {
        self.0.insert(iana::HeaderParameterPayloadHashAlg, alg);
        self
    }

    /// Returns the Hash Envelope preimage content type
    /// (`preimage-content-type`, label 259, RFC 9995), if present.
    pub fn preimage_content_type(&self) -> Result<Option<ContentType>, Error> {
        self.content_type_at(
            iana::HeaderParameterPreimageContentType,
            "preimage-content-type",
        )
    }

    /// Sets the Hash Envelope preimage content type
    /// (`preimage-content-type`, label 259, RFC 9995).
    pub fn set_preimage_content_type(&mut self, content_type: impl Into<ContentType>) -> &mut Self {
        self.set_content_type_at(iana::HeaderParameterPreimageContentType, content_type)
    }

    /// Returns the Hash Envelope payload location hint (`payload-location`,
    /// label 260, RFC 9995), if present.
    pub fn payload_location(&self) -> Result<Option<&str>, Error> {
        self.0.get_text(iana::HeaderParameterPayloadLocation)
    }

    /// Sets the Hash Envelope payload location hint (`payload-location`,
    /// label 260, RFC 9995).
    pub fn set_payload_location(&mut self, location: impl Into<String>) -> &mut Self {
        self.0
            .insert(iana::HeaderParameterPayloadLocation, location.into());
        self
    }

    fn content_type_at(&self, label: i64, name: &str) -> Result<Option<ContentType>, Error> {
        self.0
            .get(label)
            .map(|value| validate_content_type_value(value, name))
            .transpose()
    }

    fn set_content_type_at(
        &mut self,
        label: i64,
        content_type: impl Into<ContentType>,
    ) -> &mut Self {
        let value = match content_type.into() {
            ContentType::Uint(value) => Value::from(value),
            ContentType::Text(value) => Value::Text(value),
        };
        self.0.insert(label, value);
        self
    }

    /// Returns the full initialization vector (`iv`, label 5), if present.
    pub fn iv(&self) -> Result<Option<&[u8]>, Error> {
        self.0.get_bytes(iana::HeaderParameterIV)
    }

    /// Sets the full initialization vector (`iv`, label 5).
    pub fn set_iv(&mut self, iv: impl Into<Vec<u8>>) -> &mut Self {
        self.0.insert(iana::HeaderParameterIV, iv.into());
        self
    }

    /// Returns the partial initialization vector (`Partial IV`, label 6), if present.
    pub fn partial_iv(&self) -> Result<Option<&[u8]>, Error> {
        self.0.get_bytes(iana::HeaderParameterPartialIV)
    }

    /// Sets the partial initialization vector (`Partial IV`, label 6).
    pub fn set_partial_iv(&mut self, partial_iv: impl Into<Vec<u8>>) -> &mut Self {
        self.0
            .insert(iana::HeaderParameterPartialIV, partial_iv.into());
        self
    }

    /// Returns the critical protected header labels (`crit`, label 2), if present.
    pub fn crit(&self) -> Result<Option<Vec<Label>>, Error> {
        let Some(values) = self
            .0
            .get_array(iana::HeaderParameterCrit)
            .map_err(|_| Error::UnexpectedType("crit must be an array of labels".into()))?
        else {
            return Ok(None);
        };
        values
            .iter()
            .map(crate::map::label_from_cbor_value)
            .collect::<Result<Vec<_>, _>>()
            .map(Some)
    }

    /// Sets the critical protected header labels (`crit`, label 2).
    pub fn set_crit<I, L>(&mut self, labels: I) -> &mut Self
    where
        I: IntoIterator<Item = L>,
        L: Into<Label>,
    {
        let labels = labels
            .into_iter()
            .map(|label| Value::from(label.into()))
            .collect::<Vec<_>>();
        self.0.insert(iana::HeaderParameterCrit, labels);
        self
    }

    /// Returns the full legacy RFC 8152 countersignatures (label 7), if any.
    ///
    /// Parsing does not verify them. Call [`CounterSignature::verify`] for
    /// each returned value with the target structure's exact wire inputs.
    pub fn counter_signatures(&self) -> Result<Option<Vec<CounterSignature>>, Error> {
        self.0
            .get(iana::HeaderParameterCounterSignature)
            .map(crate::countersign::counter_signatures_from_value)
            .transpose()
    }

    /// Sets or removes full legacy RFC 8152 countersignatures (label 7).
    pub fn set_counter_signatures(
        &mut self,
        signatures: &[CounterSignature],
    ) -> Result<&mut Self, Error> {
        if signatures.is_empty() {
            self.0.remove(iana::HeaderParameterCounterSignature);
            return Ok(self);
        }
        let mut values = signatures
            .iter()
            .map(CounterSignature::to_value)
            .collect::<Result<Vec<_>, _>>()?;
        let value = if values.len() == 1 {
            values.pop().expect("one countersignature value")
        } else {
            Value::Array(values)
        };
        self.0.insert(iana::HeaderParameterCounterSignature, value);
        Ok(self)
    }

    /// Enforces RFC 9052 §3.1 critical-header processing: every label listed in
    /// `crit` must be understood, otherwise processing the message is a fatal
    /// error.
    ///
    /// A label is considered understood when it is one of the common header
    /// parameters this crate models natively (see [`is_understood_header`]) or
    /// when the caller lists it in `understood`. Applications that process
    /// untrusted messages SHOULD call this on the protected header of each
    /// layer (and each `COSE_Signature`) after decoding, passing the
    /// application-specific labels they are able to process.
    ///
    /// Returns `Ok(())` when there is no `crit` parameter or when every listed
    /// label is understood.
    pub fn ensure_crit_understood(&self, understood: &[Label]) -> Result<(), Error> {
        self.validate_common()?;
        let Some(crit) = self.crit()? else {
            return Ok(());
        };
        for label in crit {
            if label == Label::Int(iana::HeaderParameterCounterSignature) {
                let _ = self.counter_signatures()?;
                continue;
            }
            if is_understood_header(&label) || understood.contains(&label) {
                continue;
            }
            return Err(Error::Custom(format!(
                "unsupported critical header parameter {label}"
            )));
        }
        Ok(())
    }

    pub(crate) fn validate_common(&self) -> Result<(), Error> {
        if self.0.is_empty() {
            return Ok(());
        }
        let mut has_iv = false;
        let mut has_partial_iv = false;
        for (label, value) in self.0.range(
            Label::Int(iana::HeaderParameterAlg)..=Label::Int(iana::HeaderParameterPartialIV),
        ) {
            let Label::Int(id) = label else {
                unreachable!()
            };
            match *id {
                iana::HeaderParameterAlg => {
                    crate::map::label_from_cbor_value(value).map_err(|_| {
                        Error::UnexpectedType("expected an integer or text string".into())
                    })?;
                }
                iana::HeaderParameterCrit => {
                    let Value::Array(values) = value else {
                        return Err(Error::UnexpectedType(
                            "crit must be an array of labels".into(),
                        ));
                    };
                    if values.is_empty() {
                        return Err(Error::Custom(
                            "crit header parameter must not be empty".into(),
                        ));
                    }
                    let mut unique = std::collections::HashSet::with_capacity(values.len());
                    for item in values {
                        let crit_label = crate::map::label_from_cbor_value(item)?;
                        if !self.0.contains_label(&crit_label) {
                            return Err(Error::Custom(format!(
                                "crit references absent protected header label {crit_label}"
                            )));
                        }
                        if !unique.insert(crit_label) {
                            return Err(Error::Custom(format!(
                                "crit contains duplicate header label {item}"
                            )));
                        }
                    }
                }
                iana::HeaderParameterContentType => {
                    validate_content_type_value(value, "content type")?;
                }
                iana::HeaderParameterKid => {
                    if !matches!(value, Value::Bytes(_)) {
                        return Err(Error::UnexpectedType("expected a byte string".into()));
                    }
                }
                iana::HeaderParameterIV => {
                    if !matches!(value, Value::Bytes(_)) {
                        return Err(Error::UnexpectedType("expected a byte string".into()));
                    }
                    has_iv = true;
                }
                iana::HeaderParameterPartialIV => {
                    if !matches!(value, Value::Bytes(_)) {
                        return Err(Error::UnexpectedType("expected a byte string".into()));
                    }
                    has_partial_iv = true;
                }
                _ => {}
            }
        }
        if has_iv && has_partial_iv {
            return Err(Error::Custom(
                "IV and Partial IV must not both be present in one header bucket".into(),
            ));
        }
        Ok(())
    }
}

fn validate_content_type_value(value: &Value, name: &str) -> Result<ContentType, Error> {
    match value {
        Value::Integer(v) => u16::try_from(*v).map(ContentType::Uint).map_err(|_| {
            Error::UnexpectedType(format!(
                "{name} integer must be an unsigned 16-bit CoAP Content-Format"
            ))
        }),
        Value::Text(v) if valid_content_type_text(v) => Ok(ContentType::Text(v.clone())),
        Value::Text(_) => Err(Error::UnexpectedType(format!(
            "{name} must contain a valid media type and parameters without surrounding whitespace"
        ))),
        _ => Err(Error::UnexpectedType(format!(
            "{name} must be an unsigned integer or text string"
        ))),
    }
}

pub(crate) fn valid_content_type_text(value: &str) -> bool {
    if value.trim() != value {
        return false;
    }
    let (media_type, mut parameters) = value.split_at(value.find(';').unwrap_or(value.len()));
    let media_type = media_type.trim_end_matches([' ', '\t']);
    let Some((type_name, subtype)) = media_type.split_once('/') else {
        return false;
    };
    if !is_media_type_token(type_name) || !is_media_type_token(subtype) {
        return false;
    }
    let mut names = std::collections::HashSet::new();
    while !parameters.is_empty() {
        let Some(parameter) = parameters.strip_prefix(';') else {
            return false;
        };
        let Some((name, value)) = parameter.trim_start_matches([' ', '\t']).split_once('=') else {
            return false;
        };
        if name.is_empty()
            || !name.bytes().all(is_parameter_token_byte)
            || !names.insert(name.to_ascii_lowercase())
        {
            return false;
        }
        let Some(rest) = after_parameter_value(value) else {
            return false;
        };
        parameters = rest.trim_start_matches([' ', '\t']);
    }
    true
}

// Media type parameter values use the token or quoted-string grammar.
fn after_parameter_value(value: &str) -> Option<&str> {
    let Some(quoted) = value.strip_prefix('"') else {
        let len = value
            .bytes()
            .take_while(|&b| is_parameter_token_byte(b))
            .count();
        return (len > 0).then(|| &value[len..]);
    };
    let mut bytes = quoted.bytes().enumerate();
    while let Some((offset, mut byte)) = bytes.next() {
        match byte {
            b'"' => return Some(&quoted[offset + 1..]),
            b'\\' => byte = bytes.next()?.1,
            _ => {}
        }
        if byte.is_ascii_control() && byte != b'\t' {
            return None;
        }
    }
    None
}

fn is_parameter_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn is_media_type_token(value: &str) -> bool {
    value.len() <= 127
        && value
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$&^_.+-".contains(&b))
}

/// Returns `true` when `label` is a common header parameter this crate models
/// natively and therefore always understands (RFC 9052 §3.1: "Header
/// parameters defined in [RFC 9052] do not need to be included [in `crit`]").
/// The legacy RFC 8152 countersignature parameter is included as required by
/// RFC 9052 §3.1 for compatibility with RFC 8152 senders.
pub fn is_understood_header(label: &Label) -> bool {
    matches!(
        label,
        Label::Int(
            iana::HeaderParameterAlg
                | iana::HeaderParameterCrit
                | iana::HeaderParameterContentType
                | iana::HeaderParameterKid
                | iana::HeaderParameterIV
                | iana::HeaderParameterPartialIV
                | iana::HeaderParameterCounterSignature
        )
    )
}

impl From<CoseMap> for Header {
    fn from(value: CoseMap) -> Self {
        Header(value)
    }
}

impl From<Header> for CoseMap {
    fn from(value: Header) -> Self {
        value.0
    }
}

impl FromIterator<(Label, Value)> for Header {
    fn from_iter<T: IntoIterator<Item = (Label, Value)>>(iter: T) -> Self {
        Header(CoseMap::from_iter(iter))
    }
}

impl Deref for Header {
    type Target = CoseMap;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for Header {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Serialize for Header {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.validate_common().map_err(serde::ser::Error::custom)?;
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Header {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let header = Header(CoseMap::deserialize(deserializer)?);
        header.validate_common().map_err(serde::de::Error::custom)?;
        Ok(header)
    }
}

/// Deserializes a header from a message body that `tag::message_body`
/// already validated strictly, including duplicate keys at every depth.
pub(crate) fn deserialize_checked<'de, D>(deserializer: D) -> Result<Header, D::Error>
where
    D: Deserializer<'de>,
{
    let header = Header(CoseMap::deserialize_checked(deserializer)?);
    header.validate_common().map_err(serde::de::Error::custom)?;
    Ok(header)
}

/// Encodes a header as the `protected` byte string used inside COSE messages.
///
/// Per RFC 9052, an empty protected header is encoded as a zero-length byte
/// string rather than as the encoding of an empty map.
pub(crate) fn encode_protected(header: &Header) -> Result<Vec<u8>, Error> {
    if header.is_empty() {
        Ok(Vec::new())
    } else {
        header.to_vec()
    }
}

/// Encodes an already-validated `protected` header without re-running `validate_common`.
pub(crate) fn encode_protected_unchecked(header: &Header) -> Result<Vec<u8>, Error> {
    if header.is_empty() {
        Ok(Vec::new())
    } else {
        header.0.to_vec()
    }
}

/// Decodes the `protected` byte string of a COSE message into a [`Header`].
///
/// A zero-length byte string decodes to an empty header.
pub(crate) fn decode_protected(data: &[u8]) -> Result<Header, Error> {
    decode_protected_with_limits(data, crate::CborLimits::default())
}

pub(crate) fn decode_protected_with_limits(
    data: &[u8],
    limits: crate::CborLimits,
) -> Result<Header, Error> {
    if data.is_empty() {
        Ok(Header::new())
    } else {
        Header::from_slice_with_limits(data, limits)
    }
}

/// Validates the RFC 9052 rules that require both header buckets.
pub(crate) fn validate_header_buckets(
    protected: &Header,
    unprotected: &Header,
) -> Result<(), Error> {
    protected.validate_common()?;
    if unprotected.contains_key(iana::HeaderParameterCrit) {
        return Err(Error::Custom(
            "crit header parameter must be protected".into(),
        ));
    }
    unprotected.validate_common()?;
    if !protected.is_empty() && !unprotected.is_empty() {
        for (label, _) in protected.iter() {
            if unprotected.0.contains_label(label) {
                return Err(Error::Custom(format!(
                    "header label {label} appears in both protected and unprotected buckets"
                )));
            }
        }
        let has_iv = protected.contains_key(iana::HeaderParameterIV)
            || unprotected.contains_key(iana::HeaderParameterIV);
        let has_partial_iv = protected.contains_key(iana::HeaderParameterPartialIV)
            || unprotected.contains_key(iana::HeaderParameterPartialIV);
        if has_iv && has_partial_iv {
            return Err(Error::Custom(
                "IV and Partial IV must not both be present in one security layer".into(),
            ));
        }
    }

    Ok(())
}

/// Rechecks one security layer at a cryptographic entry point: its mutable
/// header buckets must still be valid, and its protected view must still
/// denote the exact bytes used by the cryptographic operation.
pub(crate) fn validate_layer(
    protected: &Header,
    unprotected: &Header,
    protected_raw: &[u8],
) -> Result<(), Error> {
    validate_header_buckets(protected, unprotected)?;
    validate_protected_state_unchecked(protected, protected_raw, |raw| {
        // Message layers keep private, already validated bytes. Their depth
        // may exceed the default when the caller selected custom limits.
        let mut de = cbor2::de::Deserializer::from_slice_with_recursion_limit(raw, raw.len());
        Ok(Header(CoseMap::deserialize_checked(&mut de)?))
    })
}

/// Ensures that a public protected-header view still denotes the exact raw
/// header map used by a cryptographic operation.
pub(crate) fn validate_protected_state(
    protected: &Header,
    protected_raw: &[u8],
) -> Result<(), Error> {
    protected.validate_common()?;
    // Standalone structures such as SuppPubInfo can supply raw bytes directly.
    validate_protected_state_unchecked(protected, protected_raw, decode_protected)
}

pub(crate) fn encode_protected_or_raw<'a>(
    protected: &Header,
    protected_raw: Option<&'a [u8]>,
) -> Result<std::borrow::Cow<'a, [u8]>, Error> {
    match protected_raw {
        Some(raw) => {
            validate_protected_state(protected, raw)?;
            Ok(std::borrow::Cow::Borrowed(raw))
        }
        None => encode_protected(protected).map(std::borrow::Cow::Owned),
    }
}

fn validate_protected_state_unchecked(
    protected: &Header,
    protected_raw: &[u8],
    decode: impl FnOnce(&[u8]) -> Result<Header, Error>,
) -> Result<(), Error> {
    if protected.is_empty() && protected_raw.is_empty() {
        return Ok(());
    }
    let current = encode_protected_unchecked(protected)?;
    if current == protected_raw {
        return Ok(());
    }
    // Decoded messages may retain non-preferred encodings. Compare their
    // meaning without replacing the bytes used by the cryptographic operation.
    if protected_raw.is_empty() || encode_protected_unchecked(&decode(protected_raw)?)? != current {
        return Err(Error::InvalidState(
            "protected header changed after its authenticated bytes were prepared".into(),
        ));
    }
    Ok(())
}
