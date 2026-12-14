//! [`CoseMap`]: the ordered integer/text-keyed map underlying COSE headers,
//! keys and CWT claims.

use std::collections::{btree_map, BTreeMap, HashSet};

use serde::{
    de::{MapAccess, Visitor},
    ser::SerializeMap,
    Deserialize, Deserializer, Serialize, Serializer,
};

use crate::{CborLimits, Error, Label, Value};

/// A map from [`Label`] to [`Value`], the common representation of COSE
/// header, key and CWT-claim maps (RFC 9052 / RFC 8392).
///
/// Keys are kept sorted by [`Label`]. Serializing a `CoseMap` produces a CBOR
/// map; [`CoseMap::to_vec`] uses canonical (deterministic) encoding so the
/// bytes are reproducible.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CoseMap(BTreeMap<Label, Value>);

impl CoseMap {
    /// Creates an empty map.
    pub fn new() -> Self {
        CoseMap(BTreeMap::new())
    }

    /// Returns the number of entries.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` if the map has no entries.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Returns `true` if the map contains the given label.
    pub fn contains_key(&self, key: impl Into<Label>) -> bool {
        self.0.contains_key(&key.into())
    }

    /// Returns `true` if the map contains the given borrowed label without cloning.
    pub(crate) fn contains_label(&self, key: &Label) -> bool {
        self.0.contains_key(key)
    }

    /// Iterates entries over a [`Label`] range.
    pub(crate) fn range(
        &self,
        bounds: impl std::ops::RangeBounds<Label>,
    ) -> btree_map::Range<'_, Label, Value> {
        self.0.range(bounds)
    }

    /// Returns the raw [`Value`] for a label, if present.
    pub fn get(&self, key: impl Into<Label>) -> Option<&Value> {
        self.0.get(&key.into())
    }

    /// Inserts a value, returning the previous value for the label if any.
    pub fn insert(&mut self, key: impl Into<Label>, value: impl Into<Value>) -> Option<Value> {
        self.0.insert(key.into(), value.into())
    }

    /// Removes and returns the value for a label, if present.
    pub fn remove(&mut self, key: impl Into<Label>) -> Option<Value> {
        self.0.remove(&key.into())
    }

    /// Iterates over the `(label, value)` entries in label order.
    pub fn iter(&self) -> btree_map::Iter<'_, Label, Value> {
        self.0.iter()
    }

    /// Returns the value for a label as an `i64`.
    ///
    /// Returns `Ok(None)` when the label is absent and an
    /// [`Error::UnexpectedType`] when the value is not an in-range integer.
    pub fn get_i64(&self, key: impl Into<Label>) -> Result<Option<i64>, Error> {
        match self.0.get(&key.into()) {
            None => Ok(None),
            Some(Value::Integer(i)) => i64::try_from(*i)
                .map(Some)
                .map_err(|_| Error::UnexpectedType("integer out of i64 range".into())),
            Some(_) => Err(Error::UnexpectedType("expected an integer".into())),
        }
    }

    /// Returns the value for a label as a byte string.
    pub fn get_bytes(&self, key: impl Into<Label>) -> Result<Option<&[u8]>, Error> {
        match self.0.get(&key.into()) {
            None => Ok(None),
            Some(Value::Bytes(b)) => Ok(Some(b)),
            Some(_) => Err(Error::UnexpectedType("expected a byte string".into())),
        }
    }

    /// Returns the value for a label as a text string.
    pub fn get_text(&self, key: impl Into<Label>) -> Result<Option<&str>, Error> {
        match self.0.get(&key.into()) {
            None => Ok(None),
            Some(Value::Text(s)) => Ok(Some(s)),
            Some(_) => Err(Error::UnexpectedType("expected a text string".into())),
        }
    }

    /// Returns the value for a label as an `int / tstr` COSE identifier.
    pub fn get_label(&self, key: impl Into<Label>) -> Result<Option<Label>, Error> {
        self.0
            .get(&key.into())
            .map(label_from_cbor_value)
            .transpose()
    }

    /// Returns the value for a label as a boolean.
    pub fn get_bool(&self, key: impl Into<Label>) -> Result<Option<bool>, Error> {
        match self.0.get(&key.into()) {
            None => Ok(None),
            Some(Value::Bool(b)) => Ok(Some(*b)),
            Some(_) => Err(Error::UnexpectedType("expected a boolean".into())),
        }
    }

    /// Returns the value for a label as a CBOR array.
    pub fn get_array(&self, key: impl Into<Label>) -> Result<Option<&[Value]>, Error> {
        match self.0.get(&key.into()) {
            None => Ok(None),
            Some(Value::Array(a)) => Ok(Some(a)),
            Some(_) => Err(Error::UnexpectedType("expected an array".into())),
        }
    }

    /// Decodes a `CoseMap` from CBOR bytes.
    pub fn from_slice(data: &[u8]) -> Result<Self, Error> {
        Self::from_slice_with_limits(data, CborLimits::default())
    }

    /// Decodes a `CoseMap` from CBOR bytes under explicit parser limits.
    pub(crate) fn from_slice_with_limits(data: &[u8], limits: CborLimits) -> Result<Self, Error> {
        if limits.require_definite {
            crate::strict::validate_map_with_limits(data, limits)?;
            let mut de =
                cbor2::de::Deserializer::from_slice_with_recursion_limit(data, limits.max_depth);
            return Self::deserialize_checked(&mut de).map_err(Into::into);
        }

        let Some(&first) = data.first() else {
            return Err(Error::Cbor("unexpected end of CBOR at byte 0".into()));
        };
        if (first >> 5) != 5 {
            crate::strict::validate_with_limits(data, limits)?;
            return Err(Error::UnexpectedType("expected a CBOR map".into()));
        }

        let mut de =
            cbor2::de::Deserializer::from_slice_with_recursion_limit(data, limits.max_depth);
        let mut limit_err: Option<Error> = None;
        let map = match de.deserialize_map(SinglePassMapVisitor {
            max_items: limits.max_items,
            limit_err: &mut limit_err,
        }) {
            Ok(map) => map,
            Err(err) => {
                if let Some(limit_err) = limit_err {
                    return Err(limit_err);
                }
                if matches!(err, cbor2::de::Error::RecursionLimitExceeded) {
                    return Err(Error::limit("CBOR nesting", limits.max_depth));
                }
                return Err(err.into());
            }
        };
        if de.offset() != data.len() {
            return Err(Error::Cbor(format!(
                "trailing CBOR data at byte {}",
                de.offset()
            )));
        }
        Ok(map)
    }

    /// Decodes a `CoseMap` directly from a dynamic [`Value`] without CBOR re-encoding.
    pub(crate) fn from_value(value: &Value) -> Result<Self, Error> {
        let Value::Map(entries) = value else {
            return Err(Error::UnexpectedType("expected a CBOR map".into()));
        };
        let mut items = Vec::with_capacity(entries.len());
        let mut strictly_increasing = true;
        for (k, v) in entries {
            let key = label_from_cbor_value(k)?;
            count_and_validate_value(v, &mut 0, usize::MAX)?;
            if items.last().is_some_and(|(prev, _)| prev >= &key) {
                strictly_increasing = false;
            }
            items.push((key, v.clone()));
        }
        build_unique_map(items, strictly_increasing).map_err(Error::custom)
    }

    /// Encodes the map to canonical (deterministic) CBOR bytes.
    pub fn to_vec(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::with_capacity(self.0.len().saturating_mul(8) + 1);
        self.write_canonical_to(&mut out)?;
        Ok(out)
    }

    /// Appends canonical (deterministic) CBOR bytes of this map directly to `out`.
    ///
    /// Produces byte-for-byte identical output to `cbor2::to_canonical_vec(self)`
    /// without allocating an intermediate `Value` or key-encoding scratch buffer:
    /// - Non-negative integer keys (major 0) are already sorted in canonical order.
    /// - Negative integer keys (major 1) in reverse `i64` order (`-1, -2, ...`)
    ///   are already sorted in canonical order.
    /// - Text keys (major 3) sort after all integers by `(len, utf8_bytes)`.
    pub(crate) fn write_canonical_to(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        write_head(out, 5, self.0.len() as u64);
        for (label, value) in self.0.range(Label::Int(0)..=Label::Int(i64::MAX)) {
            let Label::Int(i) = label else { unreachable!() };
            write_head(out, 0, i.unsigned_abs());
            write_canonical_value(value, out)?;
        }
        for (label, value) in self.0.range(Label::Int(i64::MIN)..Label::Int(0)).rev() {
            let Label::Int(i) = label else { unreachable!() };
            write_head(out, 1, (-1 - *i).unsigned_abs());
            write_canonical_value(value, out)?;
        }
        if matches!(self.0.last_key_value(), Some((Label::Text(_), _))) {
            let mut texts: Vec<(&str, &Value)> = self
                .0
                .range(Label::Text(String::new())..)
                .map(|(label, value)| match label {
                    Label::Text(s) => (s.as_str(), value),
                    Label::Int(_) => unreachable!(),
                })
                .collect();
            texts.sort_unstable_by(|(a, _), (b, _)| {
                (a.len(), a.as_bytes()).cmp(&(b.len(), b.as_bytes()))
            });
            for (text, value) in texts {
                write_tstr(out, text);
                write_canonical_value(value, out)?;
            }
        }
        Ok(())
    }

    /// Reads an ordinary Serde map, checking for duplicates after label conversion.
    pub(crate) fn deserialize_with_labels<'de, D>(
        deserializer: D,
        convert: fn(Label) -> Label,
    ) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct MapVisitor(fn(Label) -> Label);

        impl<'de> Visitor<'de> for MapVisitor {
            type Value = CoseMap;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a COSE map keyed by integers or text strings")
            }

            fn visit_map<A>(self, mut access: A) -> Result<CoseMap, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut entries = Vec::with_capacity(access.size_hint().unwrap_or(0).min(1024));
                let mut strictly_increasing = true;
                while let Some((key, value)) = access.next_entry::<Label, Value>()? {
                    let key = (self.0)(key);
                    if let Some((prev, _)) = entries.last() {
                        if prev >= &key {
                            strictly_increasing = false;
                        }
                    }
                    entries.push((key, value));
                }
                build_unique_map(entries, strictly_increasing).map_err(serde::de::Error::custom)
            }
        }
        deserializer.deserialize_map(MapVisitor(convert))
    }

    /// Deserializes a map whose encoding a strict pass already checked for
    /// duplicate keys at every depth, skipping the second strict pass while
    /// bulk-loading sorted entries in O(N).
    pub(crate) fn deserialize_checked<'de, D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct CheckedVisitor;

        impl<'de> Visitor<'de> for CheckedVisitor {
            type Value = CoseMap;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a COSE map")
            }

            fn visit_map<A>(self, mut access: A) -> Result<CoseMap, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut entries = Vec::with_capacity(access.size_hint().unwrap_or(0).min(1024));
                while let Some(entry) = access.next_entry::<Label, Value>()? {
                    entries.push(entry);
                }
                Ok(CoseMap(BTreeMap::from_iter(entries)))
            }
        }
        deserializer.deserialize_map(CheckedVisitor)
    }
}

fn build_unique_map(
    mut entries: Vec<(Label, Value)>,
    strictly_increasing: bool,
) -> Result<CoseMap, &'static str> {
    if !strictly_increasing {
        entries.sort_by(|(a, _), (b, _)| a.cmp(b));
        if entries.windows(2).any(|w| w[0].0 == w[1].0) {
            return Err("duplicate COSE map label");
        }
    }
    Ok(CoseMap(BTreeMap::from_iter(entries)))
}

struct SinglePassMapVisitor<'a> {
    max_items: usize,
    limit_err: &'a mut Option<Error>,
}

impl<'de> Visitor<'de> for SinglePassMapVisitor<'_> {
    type Value = CoseMap;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a COSE map keyed by integers or text strings")
    }

    fn visit_map<A>(self, mut access: A) -> Result<CoseMap, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut items = 1usize;
        if items > self.max_items {
            *self.limit_err = Some(Error::limit("CBOR item", self.max_items));
            return Err(serde::de::Error::custom("CBOR item limit exceeded"));
        }
        let mut entries = Vec::with_capacity(access.size_hint().unwrap_or(0).min(1024));
        let mut strictly_increasing = true;
        while let Some((key, value)) = access.next_entry::<Label, Value>()? {
            items = items.saturating_add(1);
            if let Err(err) = count_and_validate_value(&value, &mut items, self.max_items) {
                if matches!(err, Error::LimitExceeded { .. }) {
                    *self.limit_err = Some(err);
                    return Err(serde::de::Error::custom("CBOR item limit exceeded"));
                }
                return Err(serde::de::Error::custom(err));
            }
            if let Some((prev, _)) = entries.last() {
                if prev >= &key {
                    strictly_increasing = false;
                }
            }
            entries.push((key, value));
        }
        build_unique_map(entries, strictly_increasing).map_err(serde::de::Error::custom)
    }
}

fn count_and_validate_value(
    value: &Value,
    items: &mut usize,
    max_items: usize,
) -> Result<(), Error> {
    *items = items
        .checked_add(1)
        .ok_or_else(|| Error::Cbor("CBOR item count overflow".into()))?;
    if *items > max_items {
        return Err(Error::limit("CBOR item", max_items));
    }
    match value {
        Value::Array(elems) => {
            for elem in elems {
                count_and_validate_value(elem, items, max_items)?;
            }
        }
        Value::Tag(_, inner) => count_and_validate_value(inner, items, max_items)?,
        Value::Map(entries) => {
            validate_value_map_entries(entries)?;
            for (k, v) in entries {
                count_and_validate_value(k, items, max_items)?;
                count_and_validate_value(v, items, max_items)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn validate_value_map_entries(entries: &[(Value, Value)]) -> Result<(), Error> {
    if entries.len() <= 1 {
        return Ok(());
    }
    let mut seen = HashSet::with_capacity(entries.len());
    for (k, _) in entries {
        let mut normalized = k.clone();
        crate::strict::normalize_key_zeros(&mut normalized);
        if !seen.insert(cbor2::to_canonical_vec(&normalized)?) {
            return Err(Error::Cbor("duplicate CBOR map key".into()));
        }
    }
    Ok(())
}

/// Converts a CBOR [`Value`] into a [`Label`].
pub(crate) fn label_from_cbor_value(value: &Value) -> Result<Label, Error> {
    match value {
        Value::Integer(i) => i64::try_from(*i)
            .map(Label::Int)
            .map_err(|_| Error::UnexpectedType("integer out of i64 range".into())),
        Value::Text(s) => Ok(Label::Text(s.clone())),
        _ => Err(Error::UnexpectedType(
            "expected an integer or text string".into(),
        )),
    }
}

pub(crate) fn write_tstr(out: &mut Vec<u8>, text: &str) {
    write_head(out, 3, text.len() as u64);
    out.extend_from_slice(text.as_bytes());
}

pub(crate) fn write_label(out: &mut Vec<u8>, label: &Label) {
    match label {
        Label::Int(i) if *i >= 0 => write_head(out, 0, i.unsigned_abs()),
        Label::Int(i) => write_head(out, 1, (-1 - *i).unsigned_abs()),
        Label::Text(s) => write_tstr(out, s),
    }
}

fn write_canonical_value(value: &Value, out: &mut Vec<u8>) -> Result<(), Error> {
    match value {
        Value::Bytes(b) => crate::util::write_bstr(out, b),
        Value::Text(s) => write_tstr(out, s),
        Value::Integer(i) => {
            let n = i128::from(*i);
            if n >= 0 {
                write_head(out, 0, n as u64);
            } else {
                write_head(out, 1, (-1 - n) as u64);
            }
        }
        Value::Bool(false) => out.push(0xf4),
        Value::Bool(true) => out.push(0xf5),
        Value::Null => out.push(0xf6),
        Value::Array(items) => {
            write_head(out, 4, items.len() as u64);
            for item in items {
                write_canonical_value(item, out)?;
            }
        }
        _ => cbor2::to_canonical_vec_into(value, out)?,
    }
    Ok(())
}

/// Writes a CBOR head in its preferred (shortest) form.
pub(crate) fn write_head(out: &mut Vec<u8>, major: u8, argument: u64) {
    let major = major << 5;
    if argument < 24 {
        out.push(major | argument as u8);
    } else if argument <= 0xff {
        out.extend_from_slice(&[major | 24, argument as u8]);
    } else if argument <= 0xffff {
        out.push(major | 25);
        out.extend_from_slice(&(argument as u16).to_be_bytes());
    } else if argument <= 0xffff_ffff {
        out.push(major | 26);
        out.extend_from_slice(&(argument as u32).to_be_bytes());
    } else {
        out.push(major | 27);
        out.extend_from_slice(&argument.to_be_bytes());
    }
}

impl FromIterator<(Label, Value)> for CoseMap {
    fn from_iter<T: IntoIterator<Item = (Label, Value)>>(iter: T) -> Self {
        CoseMap(BTreeMap::from_iter(iter))
    }
}

impl<'a> IntoIterator for &'a CoseMap {
    type Item = (&'a Label, &'a Value);
    type IntoIter = btree_map::Iter<'a, Label, Value>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

impl IntoIterator for CoseMap {
    type Item = (Label, Value);
    type IntoIter = btree_map::IntoIter<Label, Value>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

impl Serialize for CoseMap {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (k, v) in &self.0 {
            map.serialize_entry(k, v)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for CoseMap {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        if deserializer.is_human_readable() {
            Self::deserialize_with_labels(deserializer, std::convert::identity)
        } else {
            let raw = cbor2::RawValue::deserialize(deserializer)?;
            Self::from_slice(raw.as_bytes()).map_err(serde::de::Error::custom)
        }
    }
}
