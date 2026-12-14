//! Strict streaming CBOR validators for protocol fields whose wire type matters.

use std::{borrow::Cow, collections::HashSet};

use serde::{de::Error as _, Deserialize, Deserializer, Serialize, Serializer};

use crate::{Error, Value};

pub(crate) const DEFAULT_MAX_DEPTH: usize = 128;
pub(crate) const DEFAULT_MAX_ITEMS: usize = 100_000;
const INLINE_MAP_KEYS: usize = 16;

/// Resource and encoding limits for strict CBOR validation.
#[derive(Clone, Copy, Debug)]
pub struct CborLimits {
    /// Maximum nested containers/tags.
    pub max_depth: usize,
    /// Maximum total decoded CBOR items.
    pub max_items: usize,
    /// Reject every indefinite-length string, array, or map.
    pub require_definite: bool,
}

impl Default for CborLimits {
    fn default() -> Self {
        Self {
            max_depth: DEFAULT_MAX_DEPTH,
            max_items: DEFAULT_MAX_ITEMS,
            require_definite: false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Unsigned,
    Negative,
    Bytes,
    Text,
    Array,
    Map,
    Tag(u64),
    Simple(u8),
    Float,
}

#[derive(Clone, Copy, Debug)]
struct Head {
    major: u8,
    additional: u8,
    argument: Option<u64>,
    start: usize,
    content_start: usize,
}

#[derive(Clone, Copy, Debug)]
struct Span {
    kind: Kind,
    start: usize,
    content_start: usize,
    end: usize,
    indefinite: bool,
}

struct Parser<'a> {
    data: &'a [u8],
    pos: usize,
    items: usize,
    limits: CborLimits,
    reject_duplicate_keys: bool,
}

impl<'a> Parser<'a> {
    fn new(data: &'a [u8], limits: CborLimits, reject_duplicate_keys: bool) -> Self {
        Self {
            data,
            pos: 0,
            items: 0,
            limits,
            reject_duplicate_keys,
        }
    }

    fn err(&self, message: impl Into<String>) -> Error {
        Error::Cbor(format!("{} at byte {}", message.into(), self.pos))
    }

    fn byte(&mut self) -> Result<u8, Error> {
        let byte = *self
            .data
            .get(self.pos)
            .ok_or_else(|| self.err("unexpected end of CBOR"))?;
        self.pos += 1;
        Ok(byte)
    }

    fn uint(&mut self, additional: u8) -> Result<Option<u64>, Error> {
        let width = match additional {
            0..=23 => return Ok(Some(u64::from(additional))),
            24 => 1,
            25 => 2,
            26 => 4,
            27 => 8,
            31 => return Ok(None),
            _ => return Err(self.err("reserved CBOR additional information")),
        };
        let end = self
            .pos
            .checked_add(width)
            .ok_or_else(|| self.err("CBOR length overflow"))?;
        let bytes = self
            .data
            .get(self.pos..end)
            .ok_or_else(|| self.err("truncated CBOR argument"))?;
        self.pos = end;
        Ok(Some(
            bytes.iter().fold(0u64, |acc, &b| (acc << 8) | u64::from(b)),
        ))
    }

    fn length(&self, value: u64) -> Result<usize, Error> {
        usize::try_from(value).map_err(|_| self.err("CBOR length does not fit usize"))
    }

    fn count_item(&mut self) -> Result<(), Error> {
        self.items = self
            .items
            .checked_add(1)
            .ok_or_else(|| self.err("CBOR item count overflow"))?;
        if self.items > self.limits.max_items {
            return Err(Error::limit("CBOR item", self.limits.max_items));
        }
        Ok(())
    }

    fn read_head(&mut self, depth: usize) -> Result<Head, Error> {
        if depth > self.limits.max_depth {
            return Err(Error::limit("CBOR nesting", self.limits.max_depth));
        }
        self.count_item()?;
        let start = self.pos;
        let initial = self.byte()?;
        if initial == 0xff {
            return Err(self.err("unexpected CBOR break"));
        }
        let major = initial >> 5;
        let additional = initial & 0x1f;
        let argument = self.uint(additional)?;
        if argument.is_none() {
            if !matches!(major, 2..=5) {
                return Err(self.err("indefinite marker is invalid for this CBOR type"));
            }
            if self.limits.require_definite {
                return Err(self.err("indefinite-length CBOR is not permitted"));
            }
        }
        Ok(Head {
            major,
            additional,
            argument,
            start,
            content_start: self.pos,
        })
    }

    fn scan(&mut self, depth: usize) -> Result<Span, Error> {
        let head = self.read_head(depth)?;
        self.scan_after_head(head, depth)
    }

    fn scan_after_head(&mut self, head: Head, depth: usize) -> Result<Span, Error> {
        let indefinite = head.argument.is_none();
        let kind = match head.major {
            0 => {
                head.argument
                    .ok_or_else(|| self.err("unsigned integer missing argument"))?;
                Kind::Unsigned
            }
            1 => {
                head.argument
                    .ok_or_else(|| self.err("negative integer missing argument"))?;
                Kind::Negative
            }
            2 | 3 => {
                let kind = if head.major == 2 {
                    Kind::Bytes
                } else {
                    Kind::Text
                };
                match head.argument {
                    Some(length) => {
                        let length = self.length(length)?;
                        let end = self
                            .pos
                            .checked_add(length)
                            .filter(|&end| end <= self.data.len())
                            .ok_or_else(|| self.err("truncated CBOR string"))?;
                        if kind == Kind::Text
                            && std::str::from_utf8(&self.data[self.pos..end]).is_err()
                        {
                            self.pos = end;
                            return Err(self.err("invalid UTF-8 in CBOR text string"));
                        }
                        self.pos = end;
                    }
                    None => loop {
                        if self.data.get(self.pos) == Some(&0xff) {
                            self.pos += 1;
                            break;
                        }
                        let chunk = self.scan(depth + 1)?;
                        if chunk.kind != kind || chunk.indefinite {
                            return Err(self.err("invalid indefinite CBOR string chunk"));
                        }
                    },
                }
                kind
            }
            4 => {
                self.for_each_array_item(head.argument, |me| {
                    me.scan(depth + 1)?;
                    Ok(())
                })?;
                Kind::Array
            }
            5 => {
                self.scan_map_entries(head.argument, depth, self.reject_duplicate_keys)?;
                Kind::Map
            }
            6 => {
                let tag = head
                    .argument
                    .ok_or_else(|| self.err("CBOR tag missing number"))?;
                self.scan(depth + 1)?;
                Kind::Tag(tag)
            }
            7 => match head.additional {
                0..=23 => Kind::Simple(head.additional),
                // RFC 8949 §3.3 forbids 0xf8 followed by a byte below 0x20.
                24 => match head.argument {
                    Some(value @ 32..=255) => Kind::Simple(value as u8),
                    _ => return Err(self.err("invalid two-byte CBOR simple value")),
                },
                25..=27 => Kind::Float,
                _ => return Err(self.err("invalid CBOR simple or floating-point value")),
            },
            _ => unreachable!(),
        };

        Ok(Span {
            kind,
            start: head.start,
            content_start: head.content_start,
            end: self.pos,
            indefinite,
        })
    }

    fn for_each_array_item(
        &mut self,
        argument: Option<u64>,
        mut visit: impl FnMut(&mut Self) -> Result<(), Error>,
    ) -> Result<usize, Error> {
        let mut count = 0usize;
        match argument {
            Some(length) => {
                let length = self.length(length)?;
                for _ in 0..length {
                    visit(self)?;
                    count += 1;
                }
            }
            None => loop {
                if self.data.get(self.pos) == Some(&0xff) {
                    self.pos += 1;
                    break;
                }
                visit(self)?;
                count += 1;
            },
        }
        Ok(count)
    }

    fn scan_map_entries(
        &mut self,
        argument: Option<u64>,
        depth: usize,
        check_keys: bool,
    ) -> Result<(), Error> {
        let pairs = match argument {
            Some(length) => Some(self.length(length)?),
            None => None,
        };
        let mut inline_keys = [&[][..]; INLINE_MAP_KEYS];
        let mut inline_len = 0usize;
        let mut heap_keys: Option<HashSet<Cow<'a, [u8]>>> =
            if check_keys && pairs.is_some_and(|p| p > INLINE_MAP_KEYS) {
                Some(HashSet::with_capacity(pairs.unwrap_or(0).min(4096)))
            } else {
                None
            };

        let mut parsed = 0usize;
        loop {
            if pairs.is_none() && self.data.get(self.pos) == Some(&0xff) {
                self.pos += 1;
                break;
            }
            if pairs == Some(parsed) {
                break;
            }
            let key = self.scan(depth + 1)?;
            if check_keys {
                let canonical = self.canonical_key(&key)?;
                if let Some(set) = &mut heap_keys {
                    if !set.insert(canonical) {
                        return Err(self.err("duplicate CBOR map key"));
                    }
                } else if let Cow::Borrowed(slice) = canonical {
                    if inline_keys[..inline_len].contains(&slice) {
                        return Err(self.err("duplicate CBOR map key"));
                    }
                    if inline_len < INLINE_MAP_KEYS {
                        inline_keys[inline_len] = slice;
                        inline_len += 1;
                    } else {
                        let mut set = HashSet::with_capacity(INLINE_MAP_KEYS * 2);
                        for &prev in &inline_keys {
                            set.insert(Cow::Borrowed(prev));
                        }
                        set.insert(Cow::Borrowed(slice));
                        heap_keys = Some(set);
                    }
                } else {
                    let mut set = HashSet::with_capacity(INLINE_MAP_KEYS);
                    for &prev in &inline_keys[..inline_len] {
                        set.insert(Cow::Borrowed(prev));
                    }
                    if !set.insert(canonical) {
                        return Err(self.err("duplicate CBOR map key"));
                    }
                    heap_keys = Some(set);
                }
            }
            if pairs.is_none() && self.data.get(self.pos) == Some(&0xff) {
                return Err(self.err("indefinite CBOR map has a key without a value"));
            }
            self.scan(depth + 1)?;
            parsed += 1;
        }
        Ok(())
    }

    /// Returns the deterministic encoding used to compare map keys.
    ///
    /// Integers and definite-length strings whose head is already in preferred
    /// form are their own deterministic encoding, so they are compared in place.
    fn canonical_key(&self, key: &Span) -> Result<Cow<'a, [u8]>, Error> {
        let raw = &self.data[key.start..key.end];
        let scalar = matches!(key.kind, Kind::Unsigned | Kind::Negative)
            || (matches!(key.kind, Kind::Bytes | Kind::Text) && !key.indefinite);
        if scalar {
            let head = &raw[..key.content_start - key.start];
            let argument = match head[0] & 0x1f {
                additional @ 0..=23 => u64::from(additional),
                _ => head[1..]
                    .iter()
                    .fold(0u64, |value, &byte| (value << 8) | u64::from(byte)),
            };
            let preferred_len = match argument {
                0..=23 => 1,
                24..=0xff => 2,
                0x100..=0xffff => 3,
                0x1_0000..=0xffff_ffff => 5,
                _ => 9,
            };
            if head.len() == preferred_len {
                return Ok(Cow::Borrowed(raw));
            }
        }
        let mut value = from_slice_with_limits::<Value>(raw, self.limits)?;
        normalize_key_zeros(&mut value);
        Ok(Cow::Owned(cbor2::to_canonical_vec(&value)?))
    }

    fn finish(&self) -> Result<(), Error> {
        if self.pos != self.data.len() {
            return Err(Error::Cbor(format!(
                "trailing CBOR data at byte {}",
                self.pos
            )));
        }
        Ok(())
    }

    fn record_shape_err(slot: &mut Option<Error>, res: Result<(), Error>) -> Result<(), Error> {
        match res {
            Ok(()) => Ok(()),
            Err(err @ (Error::Cbor(_) | Error::LimitExceeded { .. })) => Err(err),
            Err(err) => {
                if slot.is_none() {
                    *slot = Some(err);
                }
                Ok(())
            }
        }
    }

    fn expect_kind(&mut self, depth: usize, expected: Kind, name: &str) -> Result<(), Error> {
        let span = self.scan(depth)?;
        (span.kind == expected)
            .then_some(())
            .ok_or_else(|| wrong_kind(name))
    }

    fn expect_bytes_or_null(&mut self, depth: usize, name: &str) -> Result<(), Error> {
        let span = self.scan(depth)?;
        is_bytes_or_null(span.kind)
            .then_some(())
            .ok_or_else(|| wrong_bytes_or_null(name))
    }

    fn scan_tuple(
        &mut self,
        depth: usize,
        type_name: &str,
        valid_len: std::ops::RangeInclusive<usize>,
        len_msg: &str,
        mut field_fn: impl FnMut(&mut Self, usize, usize) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let head = self.read_head(depth)?;
        if head.major != 4 {
            self.scan_after_head(head, depth)?;
            return Err(wrong_kind(type_name));
        }
        let mut idx = 0usize;
        let mut shape_err = None;
        let count = self.for_each_array_item(head.argument, |me| {
            let res = field_fn(me, idx, depth + 1);
            idx += 1;
            Self::record_shape_err(&mut shape_err, res)
        })?;
        if !valid_len.contains(&count) {
            return Err(Error::UnexpectedType(len_msg.into()));
        }
        shape_err.map_or(Ok(()), Err)
    }

    fn scan_nonempty_array(
        &mut self,
        depth: usize,
        name: &str,
        mut item_fn: impl FnMut(&mut Self, usize) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let head = self.read_head(depth)?;
        if head.major != 4 {
            self.scan_after_head(head, depth)?;
            return Err(wrong_kind(name));
        }
        let mut shape_err = None;
        let count = self.for_each_array_item(head.argument, |me| {
            let res = item_fn(me, depth + 1);
            Self::record_shape_err(&mut shape_err, res)
        })?;
        if count == 0 {
            return Err(Error::Custom(format!("{name} array must not be empty")));
        }
        shape_err.map_or(Ok(()), Err)
    }

    fn scan_recipient(&mut self, depth: usize) -> Result<(), Error> {
        self.scan_tuple(
            depth,
            "COSE_recipient",
            3..=4,
            "COSE_recipient must contain 3 or 4 elements",
            |me, idx, d| match idx {
                0 => me.expect_kind(d, Kind::Bytes, "recipient protected header"),
                1 => me.expect_kind(d, Kind::Map, "recipient unprotected header"),
                2 => me.expect_bytes_or_null(d, "recipient ciphertext"),
                3 => me.scan_recipients(d, "nested recipients"),
                _ => me.scan(d).map(|_| ()),
            },
        )
    }

    fn scan_recipients(&mut self, depth: usize, name: &str) -> Result<(), Error> {
        self.scan_nonempty_array(depth, name, |me, d| me.scan_recipient(d))
    }

    fn scan_signature(&mut self, depth: usize) -> Result<(), Error> {
        self.scan_tuple(
            depth,
            "COSE_Signature",
            3..=3,
            "COSE_Signature must contain 3 elements",
            |me, idx, d| match idx {
                0 => me.expect_kind(d, Kind::Bytes, "signature protected header"),
                1 => me.expect_kind(d, Kind::Map, "signature unprotected header"),
                2 => me.expect_kind(d, Kind::Bytes, "signature value"),
                _ => me.scan(d).map(|_| ()),
            },
        )
    }

    fn scan_signatures(&mut self, depth: usize) -> Result<(), Error> {
        self.scan_nonempty_array(depth, "signatures", |me, d| me.scan_signature(d))
    }
}

// RFC 8949 §5.6.1 treats both floating-point zeros as the same map key,
// including when the key is a compound value.
pub(crate) fn normalize_key_zeros(value: &mut Value) {
    match value {
        Value::Float(n) if *n == 0.0 => *n = 0.0,
        Value::Array(items) => items.iter_mut().for_each(normalize_key_zeros),
        Value::Map(entries) => {
            for (k, v) in entries {
                normalize_key_zeros(k);
                normalize_key_zeros(v);
            }
        }
        Value::Tag(_, value) => normalize_key_zeros(value),
        _ => {}
    }
}

fn wrong_kind(name: &str) -> Error {
    Error::UnexpectedType(format!("{name} has the wrong CBOR type"))
}

fn wrong_bytes_or_null(name: &str) -> Error {
    Error::UnexpectedType(format!("{name} must be a byte string or null"))
}

fn is_bytes_or_null(kind: Kind) -> bool {
    kind == Kind::Bytes || kind == Kind::Simple(22)
}

fn root(data: &[u8], limits: CborLimits) -> Result<(Span, usize), Error> {
    let mut parser = Parser::new(data, limits, true);
    let span = parser.scan(0)?;
    parser.finish()?;
    Ok((span, parser.items))
}

pub(crate) fn from_slice_with_limits<'de, T: Deserialize<'de>>(
    data: &'de [u8],
    limits: CborLimits,
) -> Result<T, Error> {
    // The strict pass starts at depth zero. cbor2 also consumes a recursion
    // slot for an empty container at the last permitted depth.
    let mut de = cbor2::de::Deserializer::from_slice_with_recursion_limit(
        data,
        limits.max_depth.saturating_add(1),
    );
    Ok(T::deserialize(&mut de)?)
}

/// Checks wire limits and nested keys. The caller checks top-level label
/// uniqueness while building the COSE map.
pub(crate) fn validate_map_with_limits(data: &[u8], limits: CborLimits) -> Result<(), Error> {
    let mut parser = Parser::new(data, limits, true);
    let head = parser.read_head(0)?;
    if head.major != 5 {
        parser.scan_after_head(head, 0)?;
        parser.finish()?;
        return Err(Error::UnexpectedType("expected a CBOR map".into()));
    }
    parser.scan_map_entries(head.argument, 0, false)?;
    parser.finish()
}

pub(crate) fn validate_array(data: &[u8]) -> Result<(), Error> {
    let (span, _) = root(data, CborLimits::default())?;
    if span.kind != Kind::Array {
        return Err(Error::UnexpectedType("expected a CBOR array".into()));
    }
    Ok(())
}

/// Returns the exact encodings of an array's direct members while allowing a
/// malformed member to contain duplicate map keys. Callers must validate each
/// returned member independently.
pub(crate) fn independently_validated_array_members(data: &[u8]) -> Result<Vec<&[u8]>, Error> {
    let mut parser = Parser::new(data, CborLimits::default(), false);
    let head = parser.read_head(0)?;
    if head.major != 4 {
        parser.scan_after_head(head, 0)?;
        parser.finish()?;
        return Err(Error::UnexpectedType("expected a CBOR array".into()));
    }
    let mut members = Vec::with_capacity(
        head.argument
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(0)
            .min(1024),
    );
    parser.for_each_array_item(head.argument, |me| {
        let child = me.scan(1)?;
        members.push(&data[child.start..child.end]);
        Ok(())
    })?;
    parser.finish()?;
    Ok(members)
}

/// Validates one complete CBOR item, including UTF-8, duplicate keys and limits.
pub fn validate_with_limits(data: &[u8], limits: CborLimits) -> Result<(), Error> {
    root(data, limits).map(|_| ())
}

fn decode_bytes_inner(data: &[u8], allow_null: bool) -> Result<Option<Vec<u8>>, Error> {
    let mut parser = Parser::new(data, CborLimits::default(), true);
    let head = parser.read_head(0)?;
    if allow_null && head.major == 7 && head.additional == 22 {
        parser.finish()?;
        return Ok(None);
    }
    if head.major != 2 {
        parser.scan_after_head(head, 0)?;
        parser.finish()?;
        return Err(Error::UnexpectedType(if allow_null {
            "expected a CBOR byte string or null".into()
        } else {
            "expected a CBOR byte string".into()
        }));
    }
    let mut out = Vec::new();
    match head.argument {
        Some(len) => {
            let len = parser.length(len)?;
            let end = parser
                .pos
                .checked_add(len)
                .filter(|&e| e <= data.len())
                .ok_or_else(|| parser.err("truncated CBOR string"))?;
            out.extend_from_slice(&data[parser.pos..end]);
            parser.pos = end;
        }
        None => loop {
            if data.get(parser.pos) == Some(&0xff) {
                parser.pos += 1;
                break;
            }
            let chunk = parser.scan(1)?;
            if chunk.kind != Kind::Bytes || chunk.indefinite {
                return Err(parser.err("invalid indefinite CBOR string chunk"));
            }
            out.extend_from_slice(&data[chunk.content_start..chunk.end]);
        },
    }
    parser.finish()?;
    Ok(Some(out))
}

pub(crate) fn message_body(
    data: &[u8],
    expected_tag: u64,
    limits: CborLimits,
) -> Result<(&[u8], usize), Error> {
    let mut parser = Parser::new(data, limits, true);
    let mut depth = 0usize;
    let mut head = parser.read_head(depth)?;

    if head.major == 6 && head.argument == Some(55799) {
        depth += 1;
        head = parser.read_head(depth)?;
    }
    let cwt_wrapped = head.major == 6 && head.argument == Some(61);
    if cwt_wrapped {
        depth += 1;
        head = parser.read_head(depth)?;
    }
    let cose_tagged = head.major == 6 && head.argument == Some(expected_tag);
    if cose_tagged {
        depth += 1;
        head = parser.read_head(depth)?;
    } else if head.major == 6 {
        parser.scan_after_head(head, depth)?;
        parser.finish()?;
        return Err(Error::Custom(format!(
            "unexpected CBOR tag for COSE message, expected {expected_tag}"
        )));
    }

    if cwt_wrapped && !cose_tagged {
        parser.scan_after_head(head, depth)?;
        parser.finish()?;
        return Err(Error::Custom(
            "CWT tag must wrap a tagged COSE message".into(),
        ));
    }
    if head.major != 4 {
        parser.scan_after_head(head, depth)?;
        parser.finish()?;
        return Err(Error::UnexpectedType(
            "COSE message must be an array".into(),
        ));
    }

    let expected_len = match expected_tag {
        16 => 3,
        17 | 18 | 96 | 98 => 4,
        97 => 5,
        _ => {
            return Err(Error::Custom(format!(
                "unsupported COSE tag {expected_tag}"
            )))
        }
    };
    let body_start = head.start;
    let mut index = 0usize;
    let mut shape_err: Option<Error> = None;
    let count = parser.for_each_array_item(head.argument, |me| {
        let res = match (expected_tag, index) {
            (_, 0) => me.expect_kind(depth + 1, Kind::Bytes, "protected header"),
            (_, 1) => me.expect_kind(depth + 1, Kind::Map, "unprotected header"),
            (16 | 96, 2) => me.expect_bytes_or_null(depth + 1, "ciphertext"),
            (_, 2) => me.expect_bytes_or_null(depth + 1, "payload"),
            (17 | 97, 3) => me.expect_kind(depth + 1, Kind::Bytes, "MAC tag"),
            (18, 3) => me.expect_kind(depth + 1, Kind::Bytes, "signature"),
            (96, 3) | (97, 4) => me.scan_recipients(depth + 1, "recipients"),
            (98, 3) => me.scan_signatures(depth + 1),
            _ => me.scan(depth + 1).map(|_| ()),
        };
        index += 1;
        Parser::record_shape_err(&mut shape_err, res)
    })?;
    let body_end = parser.pos;
    parser.finish()?;
    if count != expected_len {
        return Err(Error::UnexpectedType(format!(
            "COSE message with tag {expected_tag} must contain {expected_len} elements"
        )));
    }
    if let Some(err) = shape_err {
        return Err(err);
    }
    let remaining_items = limits.max_items.saturating_sub(parser.items);
    Ok((&data[body_start..body_end], remaining_items))
}

pub(crate) fn tagged_body(data: &[u8], expected_tag: u64) -> Result<&[u8], Error> {
    let mut parser = Parser::new(data, CborLimits::default(), true);
    let mut depth = 0usize;
    let mut head = parser.read_head(depth)?;
    if head.major == 6 && head.argument == Some(55799) {
        depth += 1;
        head = parser.read_head(depth)?;
    }
    if head.major != 6 || head.argument != Some(expected_tag) {
        parser.scan_after_head(head, depth)?;
        parser.finish()?;
        return Err(Error::Custom(format!("expected CBOR tag {expected_tag}")));
    }
    let child = parser.scan(depth + 1)?;
    parser.finish()?;
    Ok(&data[child.start..child.end])
}

pub(crate) fn remove_known_tags(data: &[u8]) -> Result<&[u8], Error> {
    cbor2::validate_slice(data)?;
    let mut rest = data;
    for allowed in [&[55799u64][..], &[61], &[16, 17, 18, 96, 97, 98]] {
        let mut dec = cbor2::core::Decoder::from(rest);
        if matches!(dec.pull(), Ok(cbor2::core::Header::Tag(tag)) if allowed.contains(&tag)) {
            rest = &rest[dec.offset()..];
        }
    }
    Ok(rest)
}

#[derive(Debug)]
pub(crate) struct StrictBytes(pub(crate) Vec<u8>);

impl Serialize for StrictBytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for StrictBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            return serde_bytes::ByteBuf::deserialize(deserializer).map(|b| Self(b.into_vec()));
        }
        let raw = cbor2::RawValue::deserialize(deserializer)?;
        decode_bytes_inner(raw.as_bytes(), false)
            .map(|opt| Self(opt.expect("allow_null is false")))
            .map_err(D::Error::custom)
    }
}

#[derive(Debug)]
pub(crate) struct StrictOptionalBytes(pub(crate) Option<Vec<u8>>);

impl<'de> Deserialize<'de> for StrictOptionalBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            return Option::<serde_bytes::ByteBuf>::deserialize(deserializer)
                .map(|b| Self(b.map(serde_bytes::ByteBuf::into_vec)));
        }
        let raw = cbor2::RawValue::deserialize(deserializer)?;
        decode_bytes_inner(raw.as_bytes(), true)
            .map(Self)
            .map_err(D::Error::custom)
    }
}

pub(crate) mod optional_bytes {
    use super::*;

    pub(crate) fn serialize<S: Serializer>(
        value: &Option<Vec<u8>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value.as_deref() {
            Some(bytes) => serializer.serialize_some(&serde_bytes::Bytes::new(bytes)),
            None => serializer.serialize_none(),
        }
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Vec<u8>>, D::Error> {
        StrictOptionalBytes::deserialize(deserializer).map(|value| value.0)
    }
}
