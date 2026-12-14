//! COSE-HPKE protocol abstractions (`draft-ietf-cose-hpke-27`).
//!
//! This module models the cryptographic wire contracts of COSE-HPKE without
//! binding to a specific HPKE library or pre-allocating unassigned IANA
//! numbers:
//!
//! - [`HpkeHeaderLabels`] supplies the `ek` (unprotected) and `psk_id`
//!   (protected) header labels negotiated by the caller until IANA finalizes
//!   them.
//! - [`HpkeRecipientStructure`] encodes and decodes the deterministic
//!   `Recipient_structure` passed as HPKE `info` in Key Encryption mode.
//! - [`HpkeSealer`] and [`HpkeOpener`] are the pluggable cryptographic traits
//!   used by [`Encrypt0Message`](crate::Encrypt0Message) (Integrated
//!   Encryption mode) and [`Recipient`](crate::Recipient) (Key Encryption
//!   mode).

use serde::{
    de::{Error as DeError, IgnoredAny, SeqAccess, Visitor},
    ser::{Error as SerError, SerializeSeq},
    Deserialize, Deserializer, Serialize, Serializer,
};

use crate::{
    header::{
        decode_protected, encode_protected, encode_protected_or_raw, validate_header_buckets,
    },
    iana,
    util::next_seq_field,
    Error, Header, Label, Recipient, Value,
};

const HPKE_RECIPIENT_CONTEXT: &str = "HPKE Recipient";

/// Header parameter labels used by COSE-HPKE (`ek` and `psk_id`).
///
/// Because `draft-ietf-cose-hpke` has not yet received final IANA assignments
/// for `ek` and `psk_id` (draft-27 assumes `-4` and `-5`), callers pass the
/// labels explicitly so [`crate::iana`] stays strictly aligned with live IANA
/// assignments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HpkeHeaderLabels {
    /// Unprotected header label carrying the HPKE encapsulated key (`ek`).
    pub ek: Label,
    /// Protected header label carrying the HPKE PSK identifier (`psk_id`).
    pub psk_id: Label,
}

impl HpkeHeaderLabels {
    /// Creates a label pair for `ek` and `psk_id`.
    pub fn new(ek: impl Into<Label>, psk_id: impl Into<Label>) -> Self {
        Self {
            ek: ek.into(),
            psk_id: psk_id.into(),
        }
    }

    /// Validates that the configured labels are distinct and do not collide
    /// with reserved or registered non-HPKE COSE header parameters.
    pub fn validate(&self) -> Result<(), Error> {
        if self.ek == self.psk_id {
            return Err(Error::Custom(
                "COSE-HPKE ek and psk_id header labels must be distinct".into(),
            ));
        }
        for (label, name) in [(&self.ek, "ek"), (&self.psk_id, "psk_id")] {
            if !can_be_hpke_label(label) {
                return Err(Error::Custom(format!(
                    "COSE-HPKE {name} label {label} collides with a reserved or registered COSE header parameter"
                )));
            }
        }
        Ok(())
    }
}

pub(crate) fn can_be_hpke_label(label: &Label) -> bool {
    !matches!(
        label,
        Label::Int(
            iana::HeaderAlgorithmParameterC5uSender..=iana::HeaderAlgorithmParameterSalt
            | iana::HeaderAlgorithmParameterStaticKeyId..=iana::HeaderAlgorithmParameterEphemeralKey
            | iana::HeaderParameterReserved
            | iana::HeaderParameterAlg..=iana::HeaderParameterCounterSignature
            | iana::HeaderParameterCounterSignature0..=iana::HeaderParameterSdClaims
            | iana::HeaderParameterC5t..=iana::HeaderParameterC5c
            | iana::HeaderParameterX5Bag..=iana::HeaderParameterX5U
            | iana::HeaderParameterSdAlg..=iana::HeaderParameterSdAead
            | iana::HeaderParameterCuphNonce..=iana::HeaderParameter3161Ctt
            | iana::HeaderParameterReceipts..=iana::HeaderParameterVdp,
        )
    )
}

/// Inputs outside the authenticated protected header that must still identify
/// the same recipient when an external Seal operation completes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PreparedHpkeHeaders {
    labels: HpkeHeaderLabels,
    unprotected_kid: Option<Box<[u8]>>,
}

impl PreparedHpkeHeaders {
    pub(crate) fn new(labels: &HpkeHeaderLabels, unprotected: &Header) -> Result<Self, Error> {
        Ok(Self {
            labels: labels.clone(),
            unprotected_kid: unprotected.kid()?.map(Into::into),
        })
    }

    pub(crate) fn check(
        &self,
        labels: &HpkeHeaderLabels,
        unprotected: &Header,
    ) -> Result<(), Error> {
        if &self.labels != labels || self.unprotected_kid.as_deref() != unprotected.kid()? {
            return Err(Error::invalid_state(
                "COSE-HPKE header labels or kid changed after preparation",
            ));
        }
        Ok(())
    }
}

/// Output of a single-shot HPKE Seal operation (`enc` and `ct`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HpkeSealed {
    /// Serialized HPKE encapsulated key (`enc`), written to unprotected `ek`.
    pub enc: Vec<u8>,
    /// Sealed ciphertext (`ct`), written to the message or recipient ciphertext.
    pub ciphertext: Vec<u8>,
}

impl HpkeSealed {
    /// Adds Seal output to headers already checked for HPKE placement and bucket conflicts.
    pub(crate) fn attach(
        self,
        unprotected: &mut Header,
        labels: &HpkeHeaderLabels,
    ) -> Result<Vec<u8>, Error> {
        if self.enc.is_empty() {
            return Err(Error::custom(
                "COSE-HPKE encapsulated key (ek) must not be empty",
            ));
        }
        if self.ciphertext.is_empty() {
            return Err(Error::custom("COSE-HPKE Seal returned empty ciphertext"));
        }
        unprotected.insert(labels.ek.clone(), Value::Bytes(self.enc));
        Ok(self.ciphertext)
    }
}

/// Inputs prepared for an external or async COSE-HPKE Seal operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HpkeContext {
    /// Additional authenticated data (`Enc_structure` for `COSE_Encrypt0`, or
    /// caller-supplied AAD for `COSE_Recipient`).
    pub aad: Vec<u8>,
    /// HPKE `info` input (optional application info for `COSE_Encrypt0`, or
    /// deterministically encoded [`HpkeRecipientStructure`] for `COSE_Recipient`).
    pub info: Vec<u8>,
    /// Protected `psk_id` when HPKE `mode_psk` is active, or `None` for `mode_base`.
    pub psk_id: Option<Vec<u8>>,
}

/// Inputs prepared for an external or async COSE-HPKE Open operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HpkeDecryptContext {
    /// Encapsulated key bytes extracted from the unprotected `ek` header.
    pub enc: Vec<u8>,
    /// Additional authenticated data.
    pub aad: Vec<u8>,
    /// HPKE `info` input.
    pub info: Vec<u8>,
    /// Protected `psk_id` when HPKE `mode_psk` is active, or `None` for `mode_base`.
    pub psk_id: Option<Vec<u8>>,
}

/// Performs single-shot HPKE encryption for COSE-HPKE Integrated Encryption
/// (`COSE_Encrypt0`) and Key Encryption (`COSE_Recipient`).
pub trait HpkeSealer {
    /// Header labels used for `ek` and `psk_id`.
    fn header_labels(&self) -> HpkeHeaderLabels;

    /// The COSE-HPKE algorithm identifier to place in the protected header, if any.
    fn alg(&self) -> Option<Label> {
        None
    }

    /// The recipient key identifier (`kid`), if any.
    fn kid(&self) -> Option<&[u8]> {
        None
    }

    /// The HPKE pre-shared key identifier (`psk_id`) when using `mode_psk`.
    ///
    /// Use a non-empty identifier for `mode_psk`. Returning `None` selects
    /// `mode_base` and rejects any `psk_id` header.
    fn psk_id(&self) -> Option<&[u8]> {
        None
    }

    /// Seals `plaintext` using single-shot HPKE with `info` and `aad`.
    fn seal(&self, info: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<HpkeSealed, Error>;
}

/// Performs single-shot HPKE decryption for COSE-HPKE Integrated Encryption
/// (`COSE_Encrypt0`) and Key Encryption (`COSE_Recipient`).
pub trait HpkeOpener {
    /// Header labels used for `ek` and `psk_id`.
    fn header_labels(&self) -> HpkeHeaderLabels;

    /// The COSE-HPKE algorithm identifier this opener expects, if any.
    fn alg(&self) -> Option<Label> {
        None
    }

    /// The key identifier matched against the message or recipient `kid`
    /// when both are present.
    fn kid(&self) -> Option<&[u8]> {
        None
    }

    /// The HPKE pre-shared key identifier (`psk_id`) expected for `mode_psk`.
    ///
    /// Returning `None` selects `mode_base` and rejects messages carrying `psk_id`.
    fn psk_id(&self) -> Option<&[u8]> {
        None
    }

    /// Application-specific critical protected headers this opener processes.
    fn understood_critical_headers(&self) -> &[Label] {
        &[]
    }

    /// Opens `ciphertext` using single-shot HPKE with `enc`, `info` and `aad`.
    fn open(
        &self,
        enc: &[u8],
        info: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, Error>;
}

/// COSE-HPKE `Recipient_structure` (`draft-ietf-cose-hpke-27` §3.3.1):
/// `["HPKE Recipient", next_layer_alg, recipient_protected_header, recipient_extra_info]`.
///
/// Its deterministic CBOR serialization is passed as the HPKE `info` parameter
/// in Key Encryption mode, cryptographically binding the recipient protected
/// header and the next lower layer's content-encryption algorithm.
#[derive(Clone, Debug)]
pub struct HpkeRecipientStructure {
    /// Algorithm identifier of the COSE layer whose key this recipient encrypts
    /// (`int / tstr`).
    pub next_layer_alg: Label,
    /// Protected header parameters from the `COSE_Recipient`.
    pub protected: Header,
    /// Optional out-of-band extra context information (empty by default).
    pub extra_info: Vec<u8>,
    protected_raw: Option<Vec<u8>>,
}

impl PartialEq for HpkeRecipientStructure {
    fn eq(&self, other: &Self) -> bool {
        self.next_layer_alg == other.next_layer_alg
            && self.protected == other.protected
            && self.extra_info == other.extra_info
    }
}

impl HpkeRecipientStructure {
    /// Creates a new `Recipient_structure` for a newly built recipient.
    pub fn new(next_layer_alg: impl Into<Label>, protected: Header, extra_info: Vec<u8>) -> Self {
        Self {
            next_layer_alg: next_layer_alg.into(),
            protected,
            extra_info,
            protected_raw: None,
        }
    }

    /// Builds a `Recipient_structure` from a [`Recipient`], preserving any
    /// wire-decoded protected-header bytes verbatim so non-canonical encodings
    /// still match the sender's HPKE `info`.
    pub fn from_recipient(
        recipient: &Recipient,
        next_layer_alg: impl Into<Label>,
        extra_info: Vec<u8>,
    ) -> Result<Self, Error> {
        if let Some(raw) = recipient.protected_raw() {
            crate::header::validate_protected_state(&recipient.protected, raw)?;
        }
        Ok(Self {
            next_layer_alg: next_layer_alg.into(),
            protected: recipient.protected.clone(),
            extra_info,
            protected_raw: recipient.protected_raw().map(ToOwned::to_owned),
        })
    }

    /// Returns the preserved raw protected-header bytes, when available.
    pub fn protected_raw(&self) -> Option<&[u8]> {
        self.protected_raw.as_deref()
    }

    /// Decodes a `Recipient_structure` from CBOR bytes.
    pub fn from_slice(data: &[u8]) -> Result<Self, Error> {
        crate::strict::validate_array(data)?;
        Ok(cbor2::from_slice(data)?)
    }

    /// Encodes the `Recipient_structure` using RFC 8949 §4.2.1 deterministic
    /// CBOR as required by `draft-ietf-cose-hpke-27` §3.3.1.
    pub fn to_vec(&self) -> Result<Vec<u8>, Error> {
        let protected_raw =
            encode_protected_or_raw(&self.protected, self.protected_raw.as_deref())?;
        let mut out = Vec::with_capacity(24 + protected_raw.len() + self.extra_info.len());
        crate::map::write_head(&mut out, 4, 4);
        crate::map::write_tstr(&mut out, HPKE_RECIPIENT_CONTEXT);
        crate::map::write_label(&mut out, &self.next_layer_alg);
        crate::util::write_bstr(&mut out, protected_raw.as_ref());
        crate::util::write_bstr(&mut out, &self.extra_info);
        Ok(out)
    }
}

impl Serialize for HpkeRecipientStructure {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let protected_raw = encode_protected_or_raw(&self.protected, self.protected_raw.as_deref())
            .map_err(S::Error::custom)?;
        let mut seq = serializer.serialize_seq(Some(4))?;
        seq.serialize_element(HPKE_RECIPIENT_CONTEXT)?;
        seq.serialize_element(&self.next_layer_alg)?;
        seq.serialize_element(serde_bytes::Bytes::new(protected_raw.as_ref()))?;
        seq.serialize_element(serde_bytes::Bytes::new(&self.extra_info))?;
        seq.end()
    }
}

impl<'de> Deserialize<'de> for HpkeRecipientStructure {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct HpkeRecipientStructureVisitor;

        impl<'de> Visitor<'de> for HpkeRecipientStructureVisitor {
            type Value = HpkeRecipientStructure;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a COSE-HPKE Recipient_structure 4-element array")
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<HpkeRecipientStructure, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let context: String =
                    next_seq_field(&mut seq, "missing Recipient_structure context")?;
                if context != HPKE_RECIPIENT_CONTEXT {
                    return Err(A::Error::custom(format!(
                        "unexpected Recipient_structure context {context:?}, expected {HPKE_RECIPIENT_CONTEXT:?}"
                    )));
                }
                let next_layer_alg: Label = next_seq_field(&mut seq, "missing next_layer_alg")?;
                let protected_raw: crate::strict::StrictBytes =
                    next_seq_field(&mut seq, "missing recipient_protected_header")?;
                let extra_info: crate::strict::StrictBytes =
                    next_seq_field(&mut seq, "missing recipient_extra_info")?;
                if seq.next_element::<IgnoredAny>()?.is_some() {
                    return Err(A::Error::invalid_length(5, &self));
                }
                let protected = decode_protected(&protected_raw.0).map_err(A::Error::custom)?;
                Ok(HpkeRecipientStructure {
                    next_layer_alg,
                    protected,
                    extra_info: extra_info.0,
                    protected_raw: Some(protected_raw.0),
                })
            }
        }

        deserializer.deserialize_seq(HpkeRecipientStructureVisitor)
    }
}

pub(crate) fn validate_hpke_common_headers(
    protected: &Header,
    unprotected: &Header,
) -> Result<(), Error> {
    if protected.contains_key(iana::HeaderParameterIV)
        || unprotected.contains_key(iana::HeaderParameterIV)
        || protected.contains_key(iana::HeaderParameterPartialIV)
        || unprotected.contains_key(iana::HeaderParameterPartialIV)
    {
        return Err(Error::Custom(
            "COSE-HPKE messages must not carry IV or Partial IV headers".into(),
        ));
    }
    if unprotected.contains_key(iana::HeaderParameterAlg) {
        return Err(Error::Custom(
            "COSE-HPKE alg header parameter must be protected".into(),
        ));
    }
    Ok(())
}

pub(crate) fn validate_hpke_header_placement(
    protected: &Header,
    unprotected: &Header,
    labels: &HpkeHeaderLabels,
) -> Result<(), Error> {
    labels.validate()?;
    validate_hpke_common_headers(protected, unprotected)?;
    if protected.contains_key(labels.ek.clone()) {
        return Err(Error::Custom(
            "COSE-HPKE ek header parameter must be unprotected".into(),
        ));
    }
    if unprotected.contains_key(labels.psk_id.clone()) {
        return Err(Error::Custom(
            "COSE-HPKE psk_id header parameter must be protected".into(),
        ));
    }
    require_nonempty_psk_id(protected.get_bytes(labels.psk_id.clone())?)?;
    Ok(())
}

fn require_nonempty_psk_id(psk_id: Option<&[u8]>) -> Result<(), Error> {
    if psk_id == Some(&[]) {
        return Err(Error::custom(
            "COSE-HPKE mode_psk requires a non-empty psk_id",
        ));
    }
    Ok(())
}

pub(crate) fn checked_kid<'a>(
    protected: &'a Header,
    unprotected: &'a Header,
    expected: Option<&[u8]>,
) -> Result<Option<&'a [u8]>, Error> {
    let kid = crate::util::header_bytes(protected, unprotected, iana::HeaderParameterKid)?;
    if crate::util::kid_match_rank(kid, expected).is_none() {
        return Err(Error::custom("COSE-HPKE recipient kid mismatch"));
    }
    Ok(kid)
}

pub(crate) fn prepare_hpke_headers(
    protected: &mut Header,
    unprotected: &mut Header,
    labels: &HpkeHeaderLabels,
    alg: Option<Label>,
    kid: Option<&[u8]>,
    kid_in_protected: bool,
    psk_id: Option<&[u8]>,
) -> Result<Vec<u8>, Error> {
    validate_hpke_header_placement(protected, unprotected, labels)?;
    require_nonempty_psk_id(psk_id)?;
    let has_kid = checked_kid(protected, unprotected, kid)?.is_some();

    let insert_alg = match alg {
        Some(alg) => match protected.alg()? {
            Some(existing) if existing != alg => {
                return Err(Error::AlgorithmMismatch {
                    declared: existing.to_string(),
                    expected: alg.to_string(),
                });
            }
            Some(_) => None,
            None => Some(alg),
        },
        None => None,
    };

    let insert_psk_id = match psk_id {
        Some(expected_psk_id) => match protected.get_bytes(labels.psk_id.clone())? {
            Some(existing) if existing != expected_psk_id => {
                return Err(Error::Custom(
                    "COSE-HPKE protected psk_id does not match the supplied psk_id".into(),
                ));
            }
            Some(_) => None,
            None => Some(expected_psk_id),
        },
        None => {
            if protected.contains_key(labels.psk_id.clone()) {
                return Err(Error::Custom(
                    "COSE-HPKE mode_base must not carry a psk_id header parameter".into(),
                ));
            }
            None
        }
    };

    let inserted_alg = if let Some(alg) = insert_alg {
        protected.set_alg(alg);
        true
    } else {
        false
    };

    let mut inserted_kid_protected = false;
    let mut inserted_kid_unprotected = false;
    if let Some(kid) = kid {
        if !has_kid {
            if kid_in_protected {
                protected.set_kid(kid.to_vec());
                inserted_kid_protected = true;
            } else {
                unprotected.set_kid(kid.to_vec());
                inserted_kid_unprotected = true;
            }
        }
    }

    let inserted_psk_id = if let Some(psk_id) = insert_psk_id {
        protected.insert(labels.psk_id.clone(), Value::Bytes(psk_id.to_vec()));
        true
    } else {
        false
    };

    match validate_header_buckets(protected, unprotected).and_then(|()| encode_protected(protected))
    {
        Ok(raw) => Ok(raw),
        Err(err) => {
            if inserted_alg {
                protected.remove(iana::HeaderParameterAlg);
            }
            if inserted_kid_protected {
                protected.remove(iana::HeaderParameterKid);
            }
            if inserted_kid_unprotected {
                unprotected.remove(iana::HeaderParameterKid);
            }
            if inserted_psk_id {
                protected.remove(labels.psk_id.clone());
            }
            Err(err)
        }
    }
}

pub(crate) fn extract_hpke_decryption_headers<'a>(
    protected: &'a Header,
    unprotected: &'a Header,
    labels: &HpkeHeaderLabels,
    expected_alg: Option<Label>,
    expected_psk_id: Option<&[u8]>,
    understood_critical_headers: &[Label],
) -> Result<(&'a [u8], Option<Vec<u8>>), Error> {
    validate_hpke_header_placement(protected, unprotected, labels)?;
    require_nonempty_psk_id(expected_psk_id)?;

    let psk_id_header = protected.get_bytes(labels.psk_id.clone())?;
    let psk_id = match (expected_psk_id, psk_id_header) {
        (Some(expected), Some(actual)) if actual == expected => Some(actual.to_vec()),
        (Some(_), Some(_)) => {
            return Err(Error::verify("COSE-HPKE psk_id mismatch"));
        }
        (Some(_), None) => {
            return Err(Error::Custom(
                "COSE-HPKE mode_psk requires a protected psk_id header parameter".into(),
            ));
        }
        (None, Some(_)) => {
            return Err(Error::Custom(
                "COSE-HPKE mode_base rejects messages carrying a psk_id header parameter".into(),
            ));
        }
        (None, None) => None,
    };

    if psk_id.is_some() && !understood_critical_headers.contains(&labels.psk_id) {
        let mut understood = Vec::with_capacity(understood_critical_headers.len() + 1);
        understood.extend_from_slice(understood_critical_headers);
        understood.push(labels.psk_id.clone());
        protected.ensure_crit_understood(&understood)?;
    } else {
        protected.ensure_crit_understood(understood_critical_headers)?;
    }

    crate::util::check_protected_alg(protected, unprotected, expected_alg)?;

    let enc = unprotected.get_bytes(labels.ek.clone())?.ok_or_else(|| {
        Error::Custom("COSE-HPKE message is missing unprotected ek header".into())
    })?;
    if enc.is_empty() {
        return Err(Error::Custom(
            "COSE-HPKE encapsulated key (ek) must not be empty".into(),
        ));
    }

    Ok((enc, psk_id))
}
