//! Optional pure-Rust ML-DSA providers (RFC 9964 / FIPS 204) backed by
//! [`ml-dsa`](https://crates.io/crates/ml-dsa).
//!
//! This module is available with the `crypto-ml-dsa` feature. It implements
//! the crate's [`Signer`] and [`Verifier`] traits for `ML-DSA-44` (`-48`),
//! `ML-DSA-65` (`-49`), and `ML-DSA-87` (`-50`) using COSE `AKP` keys
//! (`kty = 7`, `pub = -1`, `priv = -2` holding the 32-byte FIPS 204 seed).
//!
//! Signing defaults to FIPS 204 hedged (randomized) signing using OS entropy
//! and an empty context string (`ctx = ""`, RFC 9964 §5). Callers that need
//! deterministic signing can switch the signer with
//! [`MlDsaSigner::with_deterministic`] or invoke
//! [`MlDsaSigner::sign_deterministic`] directly.

use std::fmt;

use ::ml_dsa::{
    common::getrandom::SysRng, EncodedSignature, EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87,
    MlDsaParams, Seed, Signature, SigningKey, VerifyingKey,
};
use zeroize::Zeroizing;

use crate::{iana, Error, Key, Label, Signer, Verifier};

/// Length of an ML-DSA private key seed (`priv` in RFC 9964 §4), in bytes.
pub const ML_DSA_SEED_LEN: usize = 32;

/// Signing mode used by [`MlDsaSigner`] when implementing [`Signer`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MlDsaSigningMode {
    /// FIPS 204 hedged (randomized) signing using OS randomness (recommended default).
    #[default]
    Hedged,
    /// FIPS 204 deterministic signing (no per-signature RNG required).
    Deterministic,
}

/// A pure-Rust ML-DSA signing provider for `COSE_Sign` and `COSE_Sign1` (RFC 9964).
pub struct MlDsaSigner {
    alg: i64,
    kid: Option<Vec<u8>>,
    mode: MlDsaSigningMode,
    key: MlDsaSigningKey,
}

enum MlDsaSigningKey {
    MlDsa44(Box<SigningKey<MlDsa44>>),
    MlDsa65(Box<SigningKey<MlDsa65>>),
    MlDsa87(Box<SigningKey<MlDsa87>>),
}

// Manual `Debug` keeps private key material out of formatted output.
impl fmt::Debug for MlDsaSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsaSigner")
            .field("alg", &self.alg)
            .field("kid", &self.kid)
            .field("mode", &self.mode)
            .finish_non_exhaustive()
    }
}

impl MlDsaSigner {
    /// Creates an ML-DSA signer from a COSE ML-DSA algorithm and 32-byte FIPS 204 seed.
    ///
    /// Defaults to [`MlDsaSigningMode::Hedged`].
    pub fn from_seed(alg: i64, seed: &[u8], kid: Option<Vec<u8>>) -> Result<Self, Error> {
        let seed_bytes: [u8; ML_DSA_SEED_LEN] = seed.try_into().map_err(|_| {
            Error::custom(format!(
                "ML-DSA private seed must be {ML_DSA_SEED_LEN} bytes (RFC 9964 §4)"
            ))
        })?;
        let seed_array = Zeroizing::new(Seed::from(seed_bytes));
        let key = match alg {
            iana::AlgorithmML_DSA_44 => {
                MlDsaSigningKey::MlDsa44(Box::new(SigningKey::<MlDsa44>::from_seed(&seed_array)))
            }
            iana::AlgorithmML_DSA_65 => {
                MlDsaSigningKey::MlDsa65(Box::new(SigningKey::<MlDsa65>::from_seed(&seed_array)))
            }
            iana::AlgorithmML_DSA_87 => {
                MlDsaSigningKey::MlDsa87(Box::new(SigningKey::<MlDsa87>::from_seed(&seed_array)))
            }
            _ => return Err(unsupported_alg("signing", alg)),
        };
        Ok(Self {
            alg,
            kid,
            mode: MlDsaSigningMode::Hedged,
            key,
        })
    }

    /// Creates a signer from an AKP [`Key`] carrying `alg`, `pub`, and 32-byte `priv` seed.
    ///
    /// Enforces RFC 9964 §3, §4 and §7.4: checks `kty = AKP`, `key_ops`, the
    /// 32-byte seed requirement, and that `pub` matches the public key derived
    /// from `priv`.
    pub fn from_cose_key(key: &Key) -> Result<Self, Error> {
        key.require_any_operation(&[iana::KeyOperationSign], "signing")?;
        let alg = key.required_integer_alg("ML-DSA backend")?;
        key.require_integer_kty(iana::KeyTypeAKP)?;
        let expected_pub = key.required_bytes(iana::AKPKeyParameterPub, "pub")?;
        let seed = key.required_bytes(iana::AKPKeyParameterPriv, "priv")?;
        let signer = Self::from_seed(alg, seed, key.kid_owned()?)?;
        if expected_pub != signer.public_key() {
            return Err(Error::custom(
                "COSE_Key AKP pub does not match ML-DSA private seed (RFC 9964 §7.4)",
            ));
        }
        Ok(signer)
    }

    /// Configures whether [`Signer::sign`] uses hedged or deterministic signing.
    pub fn with_signing_mode(mut self, mode: MlDsaSigningMode) -> Self {
        self.mode = mode;
        self
    }

    /// Convenience toggle for FIPS 204 deterministic signing (`true`) vs hedged
    /// signing (`false`).
    pub fn with_deterministic(mut self, deterministic: bool) -> Self {
        self.mode = if deterministic {
            MlDsaSigningMode::Deterministic
        } else {
            MlDsaSigningMode::Hedged
        };
        self
    }

    /// Returns the configured signing mode.
    pub fn signing_mode(&self) -> MlDsaSigningMode {
        self.mode
    }

    /// Produces a FIPS 204 hedged (randomized) signature over `data` with empty
    /// context (`ctx = ""`).
    pub fn sign_hedged(&self, data: &[u8]) -> Result<Vec<u8>, Error> {
        match &self.key {
            MlDsaSigningKey::MlDsa44(sk) => sign_hedged_inner(sk, data),
            MlDsaSigningKey::MlDsa65(sk) => sign_hedged_inner(sk, data),
            MlDsaSigningKey::MlDsa87(sk) => sign_hedged_inner(sk, data),
        }
    }

    /// Produces a FIPS 204 deterministic signature over `data` with empty
    /// context (`ctx = ""`).
    pub fn sign_deterministic(&self, data: &[u8]) -> Result<Vec<u8>, Error> {
        match &self.key {
            MlDsaSigningKey::MlDsa44(sk) => sign_deterministic_inner(sk, data),
            MlDsaSigningKey::MlDsa65(sk) => sign_deterministic_inner(sk, data),
            MlDsaSigningKey::MlDsa87(sk) => sign_deterministic_inner(sk, data),
        }
    }

    /// Returns the raw FIPS 204 public key bytes (`1312`, `1952`, or `2592` bytes).
    pub fn public_key(&self) -> Vec<u8> {
        match &self.key {
            MlDsaSigningKey::MlDsa44(sk) => AsRef::<VerifyingKey<MlDsa44>>::as_ref(sk.as_ref())
                .encode()
                .as_slice()
                .to_vec(),
            MlDsaSigningKey::MlDsa65(sk) => AsRef::<VerifyingKey<MlDsa65>>::as_ref(sk.as_ref())
                .encode()
                .as_slice()
                .to_vec(),
            MlDsaSigningKey::MlDsa87(sk) => AsRef::<VerifyingKey<MlDsa87>>::as_ref(sk.as_ref())
                .encode()
                .as_slice()
                .to_vec(),
        }
    }

    /// Exports the *public* AKP COSE_Key for this signer (`key_ops` = verify).
    pub fn to_cose_key(&self) -> Result<Key, Error> {
        Ok(Key::akp_verify_public(
            self.alg,
            &self.public_key(),
            self.kid.as_deref(),
        ))
    }

    /// The configured COSE ML-DSA algorithm.
    pub fn algorithm(&self) -> i64 {
        self.alg
    }
}

impl Signer for MlDsaSigner {
    fn alg(&self) -> Option<Label> {
        Some(self.alg.into())
    }

    fn kid(&self) -> Option<&[u8]> {
        self.kid.as_deref()
    }

    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, Error> {
        match self.mode {
            MlDsaSigningMode::Hedged => self.sign_hedged(data),
            MlDsaSigningMode::Deterministic => self.sign_deterministic(data),
        }
    }
}

/// A pure-Rust ML-DSA verifier for `COSE_Sign` and `COSE_Sign1` (RFC 9964).
#[derive(Clone)]
pub struct MlDsaVerifier {
    alg: i64,
    kid: Option<Vec<u8>>,
    key: MlDsaVerifyingKey,
}

#[derive(Clone)]
enum MlDsaVerifyingKey {
    MlDsa44(Box<VerifyingKey<MlDsa44>>),
    MlDsa65(Box<VerifyingKey<MlDsa65>>),
    MlDsa87(Box<VerifyingKey<MlDsa87>>),
}

impl fmt::Debug for MlDsaVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsaVerifier")
            .field("alg", &self.alg)
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

impl MlDsaVerifier {
    /// Creates an ML-DSA verifier from raw FIPS 204 public-key bytes.
    pub fn from_public_key(
        alg: i64,
        public_key: &[u8],
        kid: Option<Vec<u8>>,
    ) -> Result<Self, Error> {
        let key = match alg {
            iana::AlgorithmML_DSA_44 => {
                MlDsaVerifyingKey::MlDsa44(Box::new(decode_vk::<MlDsa44>(public_key)?))
            }
            iana::AlgorithmML_DSA_65 => {
                MlDsaVerifyingKey::MlDsa65(Box::new(decode_vk::<MlDsa65>(public_key)?))
            }
            iana::AlgorithmML_DSA_87 => {
                MlDsaVerifyingKey::MlDsa87(Box::new(decode_vk::<MlDsa87>(public_key)?))
            }
            _ => return Err(unsupported_alg("verification", alg)),
        };
        Ok(Self { alg, kid, key })
    }

    /// Creates a verifier from an AKP [`Key`] carrying `alg` and `pub`.
    pub fn from_cose_key(key: &Key) -> Result<Self, Error> {
        key.require_any_operation(&[iana::KeyOperationVerify], "signature verification")?;
        let alg = key.required_integer_alg("ML-DSA backend")?;
        key.require_integer_kty(iana::KeyTypeAKP)?;
        Self::from_public_key(
            alg,
            key.required_bytes(iana::AKPKeyParameterPub, "pub")?,
            key.kid_owned()?,
        )
    }

    /// Returns the raw FIPS 204 public key bytes.
    pub fn public_key(&self) -> Vec<u8> {
        match &self.key {
            MlDsaVerifyingKey::MlDsa44(vk) => vk.encode().as_slice().to_vec(),
            MlDsaVerifyingKey::MlDsa65(vk) => vk.encode().as_slice().to_vec(),
            MlDsaVerifyingKey::MlDsa87(vk) => vk.encode().as_slice().to_vec(),
        }
    }

    /// Exports this verifier as a public AKP COSE_Key (`key_ops` = verify).
    pub fn to_cose_key(&self) -> Result<Key, Error> {
        Ok(Key::akp_verify_public(
            self.alg,
            &self.public_key(),
            self.kid.as_deref(),
        ))
    }

    /// The configured COSE ML-DSA algorithm.
    pub fn algorithm(&self) -> i64 {
        self.alg
    }
}

impl Verifier for MlDsaVerifier {
    fn alg(&self) -> Option<Label> {
        Some(self.alg.into())
    }

    fn kid(&self) -> Option<&[u8]> {
        self.kid.as_deref()
    }

    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), Error> {
        let valid = match &self.key {
            MlDsaVerifyingKey::MlDsa44(vk) => verify_inner(vk, data, signature),
            MlDsaVerifyingKey::MlDsa65(vk) => verify_inner(vk, data, signature),
            MlDsaVerifyingKey::MlDsa87(vk) => verify_inner(vk, data, signature),
        };
        if valid {
            Ok(())
        } else {
            Err(Error::verify("ML-DSA signature mismatch"))
        }
    }
}

fn sign_hedged_inner<P: MlDsaParams>(sk: &SigningKey<P>, data: &[u8]) -> Result<Vec<u8>, Error> {
    let mut rng = SysRng;
    let sig = sk
        .expanded_key()
        .sign_randomized(data, &[], &mut rng)
        .map_err(|_| Error::custom("ML-DSA hedged signing failed"))?;
    Ok(sig.encode().as_slice().to_vec())
}

fn sign_deterministic_inner<P: MlDsaParams>(
    sk: &SigningKey<P>,
    data: &[u8],
) -> Result<Vec<u8>, Error> {
    let sig = sk
        .expanded_key()
        .sign_deterministic(data, &[])
        .map_err(|_| Error::custom("ML-DSA deterministic signing failed"))?;
    Ok(sig.encode().as_slice().to_vec())
}

fn decode_vk<P: MlDsaParams>(bytes: &[u8]) -> Result<VerifyingKey<P>, Error> {
    let encoded = EncodedVerifyingKey::<P>::try_from(bytes).map_err(|_| {
        Error::custom(format!(
            "ML-DSA public key length mismatch, got {} bytes",
            bytes.len()
        ))
    })?;
    Ok(VerifyingKey::<P>::decode(&encoded))
}

fn verify_inner<P: MlDsaParams>(vk: &VerifyingKey<P>, data: &[u8], signature: &[u8]) -> bool {
    let Ok(encoded) = EncodedSignature::<P>::try_from(signature) else {
        return false;
    };
    let Some(sig) = Signature::<P>::decode(&encoded) else {
        return false;
    };
    vk.verify_with_context(data, &[], &sig)
}

fn unsupported_alg(operation: &str, alg: i64) -> Error {
    Error::custom(format!(
        "unsupported ML-DSA {operation} algorithm {} for the built-in ML-DSA backend",
        Label::from(alg)
    ))
}
