//! COSE_Key objects and key sets (RFC 9052 §7).

use std::{
    fmt,
    ops::{Deref, DerefMut},
};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{iana, CoseMap, Error, Label, Value};

/// A COSE_Key object: a [`CoseMap`] with key-specific accessors.
///
/// Reference: <https://datatracker.ietf.org/doc/html/rfc9052#name-key-objects>.
#[derive(Clone, Default, PartialEq)]
pub struct Key(pub CoseMap);

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Algorithm-specific and private-use parameters can contain secrets.
        f.debug_struct("Key")
            .field("kty", &self.kty().ok().flatten())
            .field("alg", &self.alg().ok().flatten())
            .finish_non_exhaustive()
    }
}

impl Key {
    /// Creates an empty key.
    pub fn new() -> Self {
        Key(CoseMap::new())
    }

    /// Decodes a key from CBOR bytes.
    pub fn from_slice(data: &[u8]) -> Result<Self, Error> {
        let key = Key(CoseMap::from_slice(data)?);
        key.validate()?;
        Ok(key)
    }

    pub(crate) fn from_value(value: &Value) -> Result<Self, Error> {
        let key = Key(CoseMap::from_value(value)?);
        key.validate()?;
        Ok(key)
    }

    /// Encodes the key to canonical CBOR bytes.
    pub fn to_vec(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        self.0.to_vec()
    }

    /// Returns the key type (`kty`, label 1).
    pub fn kty(&self) -> Result<Option<Label>, Error> {
        self.0.get_label(iana::KeyParameterKty)
    }

    /// Sets the key type.
    pub fn set_kty(&mut self, kty: impl Into<Label>) -> &mut Self {
        self.0.insert(iana::KeyParameterKty, kty.into());
        self
    }

    /// Returns the key identifier (`kid`, label 2).
    pub fn kid(&self) -> Result<Option<&[u8]>, Error> {
        self.0.get_bytes(iana::KeyParameterKid)
    }

    /// Sets the key identifier.
    pub fn set_kid(&mut self, kid: impl Into<Vec<u8>>) -> &mut Self {
        self.0.insert(iana::KeyParameterKid, kid.into());
        self
    }

    /// Returns the algorithm (`alg`, label 3).
    pub fn alg(&self) -> Result<Option<Label>, Error> {
        self.0.get_label(iana::KeyParameterAlg)
    }

    /// Sets the algorithm.
    pub fn set_alg(&mut self, alg: impl Into<Label>) -> &mut Self {
        self.0.insert(iana::KeyParameterAlg, alg.into());
        self
    }

    /// Returns the key operations (`key_ops`, label 4) as a list of labels.
    pub fn ops(&self) -> Result<Option<Vec<Label>>, Error> {
        match self.0.get_array(iana::KeyParameterKeyOps)? {
            None => Ok(None),
            Some(values) => values
                .iter()
                .map(|v| {
                    crate::map::label_from_cbor_value(v).map_err(|_| {
                        Error::UnexpectedType(
                            "key_ops must be an array of integer or text labels".into(),
                        )
                    })
                })
                .collect::<Result<Vec<_>, _>>()
                .map(Some),
        }
    }

    /// Returns whether `key_ops` permits at least one registered operation.
    /// An absent `key_ops` parameter imposes no restriction.
    pub fn allows_any_operation(&self, operations: &[i64]) -> Result<bool, Error> {
        if operations.is_empty() {
            return Ok(false);
        }
        Ok(crate::util::key_ops_allow(
            self.ops()?.as_deref(),
            operations,
        ))
    }

    /// Requires `key_ops`, when present, to permit one of `operations`.
    #[cfg(any(
        feature = "crypto-ring",
        feature = "crypto-aws-lc-rs",
        feature = "crypto-ed25519-dalek",
        feature = "crypto-ml-dsa"
    ))]
    pub(crate) fn require_any_operation(
        &self,
        operations: &[i64],
        operation_name: &str,
    ) -> Result<(), Error> {
        if self.allows_any_operation(operations)? {
            Ok(())
        } else {
            Err(Error::KeyOperation(format!(
                "COSE_Key key_ops does not permit {operation_name}"
            )))
        }
    }

    #[cfg(any(
        feature = "crypto-ring",
        feature = "crypto-aws-lc-rs",
        feature = "crypto-aes-gcm",
        feature = "crypto-ml-dsa"
    ))]
    pub(crate) fn required_integer_alg(&self, provider: &str) -> Result<i64, Error> {
        match self.alg()? {
            Some(Label::Int(alg)) => Ok(alg),
            Some(Label::Text(_)) => Err(Error::custom(format!(
                "the built-in {provider} does not support text-string algorithms"
            ))),
            None => Err(Error::custom("COSE_Key is missing alg")),
        }
    }

    pub(crate) fn require_integer_kty(&self, expected: i64) -> Result<(), Error> {
        match self.kty()? {
            Some(Label::Int(kty)) if kty == expected => Ok(()),
            Some(other) => Err(Error::custom(format!(
                "COSE_Key kty mismatch, expected {}, got {other}",
                Label::from(expected)
            ))),
            None => Err(Error::custom("COSE_Key is missing kty")),
        }
    }

    #[cfg(any(
        feature = "crypto-ring",
        feature = "crypto-aws-lc-rs",
        feature = "crypto-ed25519-dalek"
    ))]
    pub(crate) fn require_integer_parameter(
        &self,
        label: i64,
        expected: i64,
        name: &str,
    ) -> Result<(), Error> {
        match self.get_label(label)? {
            Some(Label::Int(value)) if value == expected => Ok(()),
            Some(other) => Err(Error::custom(format!(
                "COSE_Key {name} mismatch, expected {}, got {other}",
                Label::from(expected)
            ))),
            None => Err(Error::custom(format!("COSE_Key is missing {name}"))),
        }
    }

    #[cfg(any(
        feature = "crypto-ring",
        feature = "crypto-aws-lc-rs",
        feature = "crypto-ed25519-dalek",
        feature = "crypto-aes-gcm",
        feature = "crypto-ml-dsa"
    ))]
    pub(crate) fn required_bytes(&self, label: i64, name: &str) -> Result<&[u8], Error> {
        self.get_bytes(label)?
            .ok_or_else(|| Error::custom(format!("COSE_Key is missing {name}")))
    }

    #[cfg(any(
        feature = "crypto-ring",
        feature = "crypto-aws-lc-rs",
        feature = "crypto-ed25519-dalek",
        feature = "crypto-aes-gcm",
        feature = "crypto-ml-dsa"
    ))]
    pub(crate) fn kid_owned(&self) -> Result<Option<Vec<u8>>, Error> {
        Ok(self.kid()?.map(ToOwned::to_owned))
    }

    /// Builds a key carrying `kty`, `alg` and an optional `kid`.
    #[cfg(any(
        feature = "crypto-ring",
        feature = "crypto-aws-lc-rs",
        feature = "crypto-ed25519-dalek",
        feature = "crypto-aes-gcm"
    ))]
    pub(crate) fn with_kty_alg(kty: i64, alg: i64, kid: Option<&[u8]>) -> Self {
        let mut key = Key::new();
        key.set_kty(kty).set_alg(alg);
        if let Some(kid) = kid {
            key.set_kid(kid.to_vec());
        }
        key
    }

    /// Extracts `(alg, k, kid, key_ops)` from a validated symmetric COSE_Key.
    #[cfg(any(
        feature = "crypto-ring",
        feature = "crypto-aws-lc-rs",
        feature = "crypto-aes-gcm"
    ))]
    #[allow(clippy::type_complexity)]
    pub(crate) fn extract_symmetric(
        &self,
        provider: &str,
        allowed_ops: &[i64],
        op_desc: &str,
    ) -> Result<(i64, &[u8], Option<Vec<u8>>, Option<Vec<Label>>), Error> {
        self.require_integer_kty(iana::KeyTypeSymmetric)?;
        let alg = self.required_integer_alg(provider)?;
        let ops = self.ops()?;
        crate::util::require_key_ops(&ops, allowed_ops, op_desc)?;
        let k = self.required_bytes(iana::SymmetricKeyParameterK, "k")?;
        Ok((alg, k, self.kid_owned()?, ops))
    }

    /// Builds a symmetric key carrying `alg`, `k`, and optionally a `kid`,
    /// a Base IV and `key_ops`.
    #[cfg(any(
        feature = "crypto-ring",
        feature = "crypto-aws-lc-rs",
        feature = "crypto-aes-gcm"
    ))]
    pub(crate) fn symmetric(
        alg: i64,
        k: &[u8],
        kid: Option<&[u8]>,
        base_iv: Option<&[u8]>,
        key_ops: &Option<Vec<Label>>,
    ) -> Self {
        let mut key = Self::with_kty_alg(iana::KeyTypeSymmetric, alg, kid);
        key.insert(iana::SymmetricKeyParameterK, k.to_vec());
        if let Some(base_iv) = base_iv {
            key.insert(iana::KeyParameterBaseIV, base_iv.to_vec());
        }
        if let Some(ops) = key_ops {
            key.set_ops(ops.clone());
        }
        key
    }

    /// Builds a public Ed25519 OKP key carrying `alg`, `crv`, `x`, an
    /// optional `kid` and `key_ops` = verify.
    #[cfg(any(
        feature = "crypto-ring",
        feature = "crypto-aws-lc-rs",
        feature = "crypto-ed25519-dalek"
    ))]
    pub(crate) fn ed25519_public(alg: i64, x: &[u8], kid: Option<&[u8]>) -> Self {
        let mut key = Self::with_kty_alg(iana::KeyTypeOKP, alg, kid);
        key.insert(iana::OKPKeyParameterCrv, iana::EllipticCurveEd25519);
        key.insert(iana::OKPKeyParameterX, x.to_vec());
        key.set_ops([iana::KeyOperationVerify]);
        key
    }

    /// Creates a public AKP (Algorithm Key Pair, RFC 9964) COSE_Key carrying
    /// `kty = AKP (7)`, `alg`, `pub`, and an optional `kid`.
    pub fn akp_public(
        alg: impl Into<Label>,
        public_key: impl Into<Vec<u8>>,
        kid: Option<&[u8]>,
    ) -> Self {
        let mut key = Key::new();
        key.set_kty(iana::KeyTypeAKP).set_alg(alg);
        if let Some(kid) = kid {
            key.set_kid(kid.to_vec());
        }
        key.insert(iana::AKPKeyParameterPub, public_key.into());
        key
    }

    /// Builds a public AKP verification COSE_Key with `key_ops` = verify.
    #[cfg(any(feature = "crypto-aws-lc-rs", feature = "crypto-ml-dsa"))]
    pub(crate) fn akp_verify_public(alg: i64, public_key: &[u8], kid: Option<&[u8]>) -> Self {
        let mut key = Self::akp_public(alg, public_key.to_vec(), kid);
        key.set_ops([iana::KeyOperationVerify]);
        key
    }

    /// Creates a private AKP (Algorithm Key Pair, RFC 9964) COSE_Key carrying
    /// `kty = AKP (7)`, `alg`, `pub`, `priv`, and an optional `kid`.
    pub fn akp_private(
        alg: impl Into<Label>,
        public_key: impl Into<Vec<u8>>,
        private_key: impl Into<Vec<u8>>,
        kid: Option<&[u8]>,
    ) -> Self {
        let mut key = Self::akp_public(alg, public_key, kid);
        key.insert(iana::AKPKeyParameterPriv, private_key.into());
        key
    }

    /// Returns the AKP public key bytes (`pub`, label -1), if present.
    /// Returns an error for other key types, which assign different meanings to -1.
    pub fn akp_pub(&self) -> Result<Option<&[u8]>, Error> {
        self.require_integer_kty(iana::KeyTypeAKP)?;
        self.0.get_bytes(iana::AKPKeyParameterPub)
    }

    /// Returns the AKP private key bytes (`priv`, label -2), if present.
    /// Returns an error for other key types.
    pub fn akp_priv(&self) -> Result<Option<&[u8]>, Error> {
        self.require_integer_kty(iana::KeyTypeAKP)?;
        self.0.get_bytes(iana::AKPKeyParameterPriv)
    }

    /// Returns the deterministic CBOR byte sequence hashed to form a COSE Key
    /// Thumbprint (RFC 9679 §3–4 and RFC 9964 §6).
    ///
    /// Supported key types are `OKP` (1), `EC2` (2, uncompressed `y` byte
    /// string only), `RSA` (3), `Symmetric` (4), `HSS-LMS` (5) and `AKP` (7).
    /// Optional key parameters are excluded so the thumbprint identifies the
    /// key material itself regardless of auxiliary attributes.
    pub fn thumbprint_input(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let kty = match self.kty()? {
            Some(Label::Int(kty)) => kty,
            Some(_) => {
                return Err(Error::UnexpectedType(
                    "COSE Key Thumbprint requires an integer kty".into(),
                ));
            }
            None => return Err(Error::Custom("COSE_Key is missing required kty".into())),
        };

        let mut minimal = CoseMap::new();
        minimal.insert(iana::KeyParameterKty, kty);

        match kty {
            iana::KeyTypeOKP => {
                let crv = self.required_thumbprint_int(iana::OKPKeyParameterCrv, "crv")?;
                let x = self.required_thumbprint_bytes(iana::OKPKeyParameterX, "x")?;
                minimal.insert(iana::OKPKeyParameterCrv, crv);
                minimal.insert(iana::OKPKeyParameterX, x.to_vec());
            }
            iana::KeyTypeEC2 => {
                let crv = self.required_thumbprint_int(iana::EC2KeyParameterCrv, "crv")?;
                let x = self.required_thumbprint_bytes(iana::EC2KeyParameterX, "x")?;
                let y = match self.0.get(iana::EC2KeyParameterY) {
                    Some(Value::Bytes(y)) => y.as_slice(),
                    Some(Value::Bool(_)) => {
                        return Err(Error::UnexpectedType(
                            "COSE Key Thumbprint for EC2 requires an uncompressed y byte string (RFC 9679 §4.2)"
                                .into(),
                        ));
                    }
                    Some(_) => {
                        return Err(Error::UnexpectedType(
                            "COSE_Key y must be a byte string".into(),
                        ));
                    }
                    None => {
                        return Err(Error::Custom(
                            "COSE_Key is missing required y for thumbprint".into(),
                        ));
                    }
                };
                minimal.insert(iana::EC2KeyParameterCrv, crv);
                minimal.insert(iana::EC2KeyParameterX, x.to_vec());
                minimal.insert(iana::EC2KeyParameterY, y.to_vec());
            }
            iana::KeyTypeRSA => {
                let n = self.required_thumbprint_bytes(iana::RSAKeyParameterN, "n")?;
                let e = self.required_thumbprint_bytes(iana::RSAKeyParameterE, "e")?;
                minimal.insert(iana::RSAKeyParameterN, n.to_vec());
                minimal.insert(iana::RSAKeyParameterE, e.to_vec());
            }
            iana::KeyTypeSymmetric => {
                let k = self.required_thumbprint_bytes(iana::SymmetricKeyParameterK, "k")?;
                minimal.insert(iana::SymmetricKeyParameterK, k.to_vec());
            }
            iana::KeyTypeHSS_LMS => {
                let pub_key =
                    self.required_thumbprint_bytes(iana::HSS_LMSKeyParameterPub, "pub")?;
                minimal.insert(iana::HSS_LMSKeyParameterPub, pub_key.to_vec());
            }
            iana::KeyTypeAKP => {
                let alg = self.required_thumbprint_int(iana::KeyParameterAlg, "alg")?;
                let pub_key = self.required_thumbprint_bytes(iana::AKPKeyParameterPub, "pub")?;
                minimal.insert(iana::KeyParameterAlg, alg);
                minimal.insert(iana::AKPKeyParameterPub, pub_key.to_vec());
            }
            other => {
                return Err(Error::Custom(format!(
                    "COSE Key Thumbprint is not defined for kty {other}"
                )));
            }
        }

        minimal.to_vec()
    }

    /// Computes a COSE Key Thumbprint (RFC 9679 / RFC 9964 §6) by applying a
    /// caller-supplied hash function to [`thumbprint_input`](Self::thumbprint_input).
    pub fn thumbprint_with<F, T>(&self, hash: F) -> Result<T, Error>
    where
        F: FnOnce(&[u8]) -> T,
    {
        Ok(hash(&self.thumbprint_input()?))
    }

    /// Computes the SHA-256 COSE Key Thumbprint (RFC 9679 / RFC 9964 §6).
    #[cfg(any(feature = "crypto-ring", feature = "crypto-aws-lc-rs"))]
    pub fn thumbprint_sha256(&self) -> Result<[u8; 32], Error> {
        self.thumbprint_with(crate::crypto::sha256)
    }

    fn required_thumbprint_int(&self, label: i64, name: &str) -> Result<i64, Error> {
        match self.0.get_label(label)? {
            Some(Label::Int(value)) => Ok(value),
            Some(Label::Text(_)) => Err(Error::UnexpectedType(format!(
                "COSE Key Thumbprint requires an integer {name}"
            ))),
            None => Err(Error::Custom(format!(
                "COSE_Key is missing required {name} for thumbprint"
            ))),
        }
    }

    fn required_thumbprint_bytes(&self, label: i64, name: &str) -> Result<&[u8], Error> {
        self.0.get_bytes(label)?.ok_or_else(|| {
            Error::Custom(format!(
                "COSE_Key is missing required {name} for thumbprint"
            ))
        })
    }

    /// Sets the key operations.
    pub fn set_ops<I, L>(&mut self, ops: I) -> &mut Self
    where
        I: IntoIterator<Item = L>,
        L: Into<Label>,
    {
        let values: Vec<Value> = ops.into_iter().map(|op| Value::from(op.into())).collect();
        self.0.insert(iana::KeyParameterKeyOps, values);
        self
    }

    /// Returns the base IV (`Base IV`, label 5).
    pub fn base_iv(&self) -> Result<Option<&[u8]>, Error> {
        self.0.get_bytes(iana::KeyParameterBaseIV)
    }

    /// Checks RFC 9052 and RFC 9964 key-object invariants enforced by this crate.
    pub fn validate(&self) -> Result<(), Error> {
        let Some(kty) = self.kty()? else {
            return Err(Error::Custom("COSE_Key is missing required kty".into()));
        };
        let alg = self.alg()?;
        let _ = self.ops()?;
        let _ = self.kid()?;
        let _ = self.base_iv()?;
        if kty == Label::Int(iana::KeyTypeAKP) {
            let alg = alg.ok_or_else(|| Error::custom("AKP COSE_Key is missing required alg"))?;
            self.validate_akp_parameters(&alg)?;
        }
        Ok(())
    }

    /// Checks the wire representation without requiring a cryptographic backend.
    pub(crate) fn validate_akp_parameters(&self, alg: &Label) -> Result<&[u8], Error> {
        let public = self
            .0
            .get_bytes(iana::AKPKeyParameterPub)?
            .ok_or_else(|| Error::custom("AKP COSE_Key is missing required pub parameter"))?;
        let private = self.0.get_bytes(iana::AKPKeyParameterPriv)?;
        if public.is_empty() || private == Some(&[]) {
            return Err(Error::custom("AKP COSE_Key parameters must not be empty"));
        }
        let public_len = match alg {
            Label::Int(iana::AlgorithmML_DSA_44) => 1312,
            Label::Int(iana::AlgorithmML_DSA_65) => 1952,
            Label::Int(iana::AlgorithmML_DSA_87) => 2592,
            _ => return Ok(public),
        };
        if public.len() != public_len {
            return Err(Error::custom(format!(
                "ML-DSA public key must be {public_len} bytes"
            )));
        }
        if private.is_some_and(|seed| seed.len() != 32) {
            return Err(Error::custom(
                "ML-DSA private seed must be 32 bytes (RFC 9964 §4)",
            ));
        }
        Ok(public)
    }
}

impl Deref for Key {
    type Target = CoseMap;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for Key {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Serialize for Key {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.validate().map_err(serde::ser::Error::custom)?;
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Key {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let key = Key(CoseMap::deserialize(deserializer)?);
        key.validate().map_err(serde::de::Error::custom)?;
        Ok(key)
    }
}

impl TryFrom<Value> for Key {
    type Error = Error;

    fn try_from(value: Value) -> Result<Self, Self::Error> {
        Self::from_value(&value)
    }
}

/// A set of [`Key`] objects (a COSE_KeySet, encoded as a CBOR array).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct KeySet(pub Vec<Key>);

impl KeySet {
    /// Creates an empty key set.
    pub fn new() -> Self {
        KeySet(Vec::new())
    }

    /// Decodes a key set from CBOR bytes.
    ///
    /// Entries are processed independently as required by RFC 9052: malformed
    /// or unsupported entries are ignored, while valid keys remain available.
    pub fn from_slice(data: &[u8]) -> Result<Self, Error> {
        let members = crate::strict::independently_validated_array_members(data)?;
        let keys = members
            .into_iter()
            .filter_map(|member| Key::from_slice(member).ok())
            .collect();
        let key_set = KeySet(keys);
        key_set.validate()?;
        Ok(key_set)
    }

    /// Compatibility alias for the RFC-compliant [`KeySet::from_slice`].
    #[deprecated(note = "`KeySet::from_slice` has the same behavior")]
    pub fn from_slice_lenient(data: &[u8]) -> Result<Self, Error> {
        Self::from_slice(data)
    }

    /// Decodes a key set and rejects the entire set if any entry is malformed.
    pub fn from_slice_strict(data: &[u8]) -> Result<Self, Error> {
        crate::strict::validate_array(data)?;
        let keys = cbor2::from_slice::<Vec<Key>>(data)?;
        let key_set = KeySet(keys);
        key_set.validate()?;
        Ok(key_set)
    }

    /// Encodes the key set to canonical CBOR bytes.
    pub fn to_vec(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let mut out = Vec::with_capacity(self.0.len().saturating_mul(32) + 1);
        crate::map::write_head(&mut out, 4, self.0.len() as u64);
        for key in &self.0 {
            key.0.write_canonical_to(&mut out)?;
        }
        Ok(out)
    }

    /// Returns all keys whose `kid` matches.
    pub fn lookup<'a>(&'a self, kid: &'a [u8]) -> impl Iterator<Item = &'a Key> + 'a {
        self.0
            .iter()
            .filter(move |k| matches!(k.kid(), Ok(Some(id)) if id == kid))
    }

    /// Checks RFC 9052 key-set invariants enforced by this crate.
    pub fn validate(&self) -> Result<(), Error> {
        if self.0.is_empty() {
            return Err(Error::Custom(
                "COSE_KeySet must contain at least one key".into(),
            ));
        }
        for key in &self.0 {
            key.validate()?;
        }
        Ok(())
    }
}

impl Deref for KeySet {
    type Target = Vec<Key>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for KeySet {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Serialize for KeySet {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.validate().map_err(serde::ser::Error::custom)?;
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for KeySet {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        if deserializer.is_human_readable() {
            let key_set = KeySet(Vec::<Key>::deserialize(deserializer)?);
            key_set.validate().map_err(serde::de::Error::custom)?;
            Ok(key_set)
        } else {
            let raw = cbor2::RawValue::deserialize(deserializer)?;
            KeySet::from_slice(raw.as_bytes()).map_err(serde::de::Error::custom)
        }
    }
}
