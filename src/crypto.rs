//! Optional built-in cryptographic providers.
//!
//! This module is available with the `crypto-ring` or `crypto-aws-lc-rs`
//! feature. Both back the same providers with an API-compatible backend
//! ([`ring`](https://crates.io/crates/ring) or
//! [`aws-lc-rs`](https://crates.io/crates/aws-lc-rs), respectively); when both
//! features are enabled, `ring` handles classical algorithms while `aws-lc-rs`
//! additionally supplies post-quantum ML-DSA (so Cargo feature unification stays
//! additive). It implements the crate's pluggable traits for the algorithms the
//! backend exposes in COSE wire-compatible form:
//!
//! - signatures: Ed25519/EdDSA, ESP256/ES256, ESP384/ES384,
//!   RS256/384/512, PS256/384/512, and ML-DSA-44/65/87 (with `crypto-aws-lc-rs`)
//! - MACs: HMAC 256/64, HMAC 256/256, HMAC 384/384, HMAC 512/512
//! - AEAD content encryption: A128GCM, A256GCM, ChaCha20/Poly1305
//!
//! Algorithms not supported by the backend are rejected during provider
//! construction.

use std::{fmt, sync::Arc};

#[cfg(feature = "crypto-ring")]
use ring as backend;

#[cfg(all(feature = "crypto-aws-lc-rs", not(feature = "crypto-ring")))]
use aws_lc_rs as backend;

use backend::{
    aead, digest, hmac, rand, rsa, signature,
    signature::{KeyPair, RsaParameters},
};

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{iana, Encryptor, Error, Key, Label, Macer, Signer, Verifier};

pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    let out = digest::digest(&digest::SHA256, data);
    out.as_ref()
        .try_into()
        .expect("SHA-256 digest is always 32 bytes")
}

/// A built-in HMAC provider for COSE_Mac and COSE_Mac0.
#[derive(Clone)]
pub struct RingMacer {
    alg: i64,
    kid: Option<Vec<u8>>,
    key: Arc<hmac::Key>,
    // Retained so the symmetric `k` can be re-exported by `to_cose_key`;
    // `hmac::Key` does not expose its raw bytes. The shared allocation is
    // zeroized when the final clone is dropped.
    raw_key: Arc<Zeroizing<Vec<u8>>>,
    tag_len: usize,
    key_ops: Option<Vec<Label>>,
}

// Manual `Debug` keeps the raw key material out of formatted output.
impl fmt::Debug for RingMacer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RingMacer")
            .field("alg", &self.alg)
            .field("kid", &self.kid)
            .field("tag_len", &self.tag_len)
            .finish_non_exhaustive()
    }
}

impl RingMacer {
    /// Creates a provider from a COSE HMAC algorithm and raw key bytes.
    pub fn new(alg: i64, key: &[u8], kid: Option<Vec<u8>>) -> Result<Self, Error> {
        let (algorithm, tag_len) = hmac_algorithm(alg)?;
        Ok(Self {
            alg,
            kid,
            key: Arc::new(hmac::Key::new(algorithm, key)),
            raw_key: Arc::new(Zeroizing::new(key.to_vec())),
            tag_len,
            key_ops: None,
        })
    }

    /// Creates a provider from a symmetric [`Key`] carrying `alg` and `k`.
    pub fn from_cose_key(key: &Key) -> Result<Self, Error> {
        key.require_integer_kty(iana::KeyTypeSymmetric)?;
        let alg = key.required_integer_alg("crypto backend")?;
        let ops = key.ops()?;
        crate::util::require_key_ops(
            &ops,
            &[iana::KeyOperationMacCreate, iana::KeyOperationMacVerify],
            "MAC creation or verification",
        )?;
        let mut macer = Self::new(
            alg,
            key.required_bytes(iana::SymmetricKeyParameterK, "k")?,
            key.kid_owned()?,
        )?;
        macer.key_ops = ops;
        Ok(macer)
    }

    /// Exports this provider as a symmetric COSE_Key carrying `alg` and `k`.
    ///
    /// The result round-trips through [`RingMacer::from_cose_key`].
    /// Note the exported [`Key`] holds an unprotected copy of the secret; it
    /// is the caller's responsibility to handle it carefully.
    pub fn to_cose_key(&self) -> Result<Key, Error> {
        Ok(Key::symmetric(
            self.alg,
            self.raw_key.as_slice(),
            self.kid.as_deref(),
            None,
            &self.key_ops,
        ))
    }

    /// The configured COSE algorithm.
    pub fn algorithm(&self) -> i64 {
        self.alg
    }
}

impl Macer for RingMacer {
    fn alg(&self) -> Option<Label> {
        Some(self.alg.into())
    }

    fn kid(&self) -> Option<&[u8]> {
        self.kid.as_deref()
    }

    fn mac_create(&self, data: &[u8]) -> Result<Vec<u8>, Error> {
        crate::util::require_key_ops(&self.key_ops, &[iana::KeyOperationMacCreate], "MAC create")?;
        let tag = hmac::sign(self.key.as_ref(), data);
        Ok(tag.as_ref()[..self.tag_len].to_vec())
    }

    fn mac_verify(&self, data: &[u8], tag: &[u8]) -> Result<(), Error> {
        crate::util::require_key_ops(&self.key_ops, &[iana::KeyOperationMacVerify], "MAC verify")?;
        if tag.len() != self.tag_len {
            return Err(Error::verify("HMAC tag length mismatch"));
        }
        let expected = hmac::sign(self.key.as_ref(), data);
        if bool::from(expected.as_ref()[..self.tag_len].ct_eq(tag)) {
            Ok(())
        } else {
            Err(Error::verify("HMAC tag mismatch"))
        }
    }
}

/// A built-in AEAD provider for COSE_Encrypt and COSE_Encrypt0 content.
#[derive(Clone)]
pub struct RingEncryptor {
    alg: i64,
    kid: Option<Vec<u8>>,
    // `Arc` keeps `RingEncryptor: Clone` uniform across backends: `ring`'s
    // `LessSafeKey` is `Clone` but `aws-lc-rs`'s is not.
    key: Arc<aead::LessSafeKey>,
    // Retained so the symmetric `k` can be re-exported by `to_cose_key`;
    // `aead::LessSafeKey` does not expose its raw bytes. The shared allocation
    // is zeroized when the final clone is dropped.
    raw_key: Arc<Zeroizing<Vec<u8>>>,
    base_iv: Option<Vec<u8>>,
    key_ops: Option<Vec<Label>>,
}

// Manual `Debug` keeps the raw key material out of formatted output.
impl fmt::Debug for RingEncryptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RingEncryptor")
            .field("alg", &self.alg)
            .field("kid", &self.kid)
            .field("base_iv", &self.base_iv)
            .finish_non_exhaustive()
    }
}

impl RingEncryptor {
    /// Creates a provider from a COSE AEAD algorithm and raw content-encryption key.
    pub fn new(alg: i64, key: &[u8], kid: Option<Vec<u8>>) -> Result<Self, Error> {
        let algorithm = aead_algorithm(alg)?;
        let unbound = aead::UnboundKey::new(algorithm, key)
            .map_err(|_| Error::custom("invalid AEAD key length"))?;
        Ok(Self {
            alg,
            kid,
            key: Arc::new(aead::LessSafeKey::new(unbound)),
            raw_key: Arc::new(Zeroizing::new(key.to_vec())),
            base_iv: None,
            key_ops: None,
        })
    }

    /// Creates a provider from a symmetric [`Key`] carrying `alg` and `k`.
    pub fn from_cose_key(key: &Key) -> Result<Self, Error> {
        key.require_integer_kty(iana::KeyTypeSymmetric)?;
        let alg = key.required_integer_alg("crypto backend")?;
        let ops = key.ops()?;
        crate::util::require_key_ops(
            &ops,
            &[iana::KeyOperationEncrypt, iana::KeyOperationDecrypt],
            "encryption or decryption",
        )?;
        let mut encryptor = Self::new(
            alg,
            key.required_bytes(iana::SymmetricKeyParameterK, "k")?,
            key.kid_owned()?,
        )?;
        encryptor.base_iv = key.base_iv()?.map(ToOwned::to_owned);
        encryptor.key_ops = ops;
        Ok(encryptor)
    }

    /// Sets the Base IV used with COSE `Partial IV`.
    pub fn with_base_iv(mut self, base_iv: impl Into<Vec<u8>>) -> Self {
        self.base_iv = Some(base_iv.into());
        self
    }

    /// Exports this provider as a symmetric COSE_Key carrying `alg`, `k` and,
    /// when configured, the Base IV.
    ///
    /// The result round-trips through [`RingEncryptor::from_cose_key`].
    /// Note the exported [`Key`] holds an unprotected copy of the secret; it
    /// is the caller's responsibility to handle it carefully.
    pub fn to_cose_key(&self) -> Result<Key, Error> {
        Ok(Key::symmetric(
            self.alg,
            self.raw_key.as_slice(),
            self.kid.as_deref(),
            self.base_iv.as_deref(),
            &self.key_ops,
        ))
    }

    /// The configured COSE algorithm.
    pub fn algorithm(&self) -> i64 {
        self.alg
    }
}

impl Encryptor for RingEncryptor {
    fn alg(&self) -> Option<Label> {
        Some(self.alg.into())
    }

    fn kid(&self) -> Option<&[u8]> {
        self.kid.as_deref()
    }

    fn nonce_size(&self) -> usize {
        aead::NONCE_LEN
    }

    fn base_iv(&self) -> Option<&[u8]> {
        self.base_iv.as_deref()
    }

    fn encrypt(&self, nonce: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
        crate::util::require_key_ops(&self.key_ops, &[iana::KeyOperationEncrypt], "encryption")?;
        let nonce = aead::Nonce::try_assume_unique_for_key(nonce)
            .map_err(|_| Error::custom("invalid AEAD nonce length"))?;
        let capacity = plaintext
            .len()
            .checked_add(self.key.algorithm().tag_len())
            .ok_or_else(|| Error::custom("AEAD ciphertext size overflow"))?;
        let mut out = Vec::with_capacity(capacity);
        out.extend_from_slice(plaintext);
        self.key
            .seal_in_place_append_tag(nonce, aead::Aad::from(aad), &mut out)
            .map_err(|_| Error::custom("AEAD encryption failed"))?;
        Ok(out)
    }

    fn decrypt(&self, nonce: &[u8], ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
        crate::util::require_key_ops(&self.key_ops, &[iana::KeyOperationDecrypt], "decryption")?;
        let nonce = aead::Nonce::try_assume_unique_for_key(nonce)
            .map_err(|_| Error::custom("invalid AEAD nonce length"))?;
        let mut in_out = ciphertext.to_vec();
        let plaintext_len = self
            .key
            .open_in_place(nonce, aead::Aad::from(aad), &mut in_out)
            .map_err(|_| Error::verify("AEAD authentication failed"))?
            .len();
        in_out.truncate(plaintext_len);
        Ok(in_out)
    }
}

/// A built-in signing provider for COSE_Sign and COSE_Sign1.
#[derive(Debug)]
pub struct RingSigner {
    alg: i64,
    kid: Option<Vec<u8>>,
    key: RingSigningKey,
}

enum RingSigningKey {
    Ed25519(signature::Ed25519KeyPair),
    Ecdsa(signature::EcdsaKeyPair),
    Rsa {
        key_pair: rsa::KeyPair,
        padding: &'static dyn signature::RsaEncoding,
    },
    #[cfg(feature = "crypto-aws-lc-rs")]
    MlDsa(aws_lc_rs::signature::PqdsaKeyPair),
}

impl fmt::Debug for RingSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RingSigningKey::Ed25519(_) => f.write_str("Ed25519"),
            RingSigningKey::Ecdsa(_) => f.write_str("Ecdsa"),
            RingSigningKey::Rsa { .. } => f.write_str("Rsa"),
            #[cfg(feature = "crypto-aws-lc-rs")]
            RingSigningKey::MlDsa(_) => f.write_str("MlDsa"),
        }
    }
}

impl RingSigner {
    /// Creates a signer from a COSE_Key.
    pub fn from_cose_key(key: &Key) -> Result<Self, Error> {
        key.require_any_operation(&[iana::KeyOperationSign], "signing")?;
        let alg = key.required_integer_alg("crypto backend")?;
        match alg {
            iana::AlgorithmEdDSA | iana::AlgorithmEd25519 => Self::ed25519_from_cose_key(key, alg),
            iana::AlgorithmES256
            | iana::AlgorithmESP256
            | iana::AlgorithmES384
            | iana::AlgorithmESP384 => Self::ecdsa_from_cose_key(key, alg),
            iana::AlgorithmRS256
            | iana::AlgorithmRS384
            | iana::AlgorithmRS512
            | iana::AlgorithmPS256
            | iana::AlgorithmPS384
            | iana::AlgorithmPS512 => Self::rsa_from_cose_key(key, alg),
            #[cfg(feature = "crypto-aws-lc-rs")]
            iana::AlgorithmML_DSA_44 | iana::AlgorithmML_DSA_65 | iana::AlgorithmML_DSA_87 => {
                Self::ml_dsa_from_cose_key(key, alg)
            }
            _ => Err(unsupported_alg("signing", alg)),
        }
    }

    /// Creates an Ed25519 signer from PKCS#8 private-key bytes.
    pub fn ed25519_from_pkcs8(pkcs8: &[u8], kid: Option<Vec<u8>>) -> Result<Self, Error> {
        Self::ed25519_from_pkcs8_with_alg(iana::AlgorithmEd25519, pkcs8, kid)
    }

    /// Creates an Ed25519 signer using either the fully specified Ed25519
    /// identifier or the legacy generic EdDSA identifier.
    pub fn ed25519_from_pkcs8_with_alg(
        alg: i64,
        pkcs8: &[u8],
        kid: Option<Vec<u8>>,
    ) -> Result<Self, Error> {
        require_ed25519_alg(alg)?;
        let key = signature::Ed25519KeyPair::from_pkcs8(pkcs8)
            .map_err(|_| Error::custom("invalid Ed25519 PKCS#8 key"))?;
        Ok(Self {
            alg,
            kid,
            key: RingSigningKey::Ed25519(key),
        })
    }

    /// Creates an Ed25519 signer from the COSE OKP private seed and public key.
    pub fn ed25519_from_seed_and_public_key(
        seed: &[u8],
        public_key: &[u8],
        kid: Option<Vec<u8>>,
    ) -> Result<Self, Error> {
        Self::ed25519_from_seed_and_public_key_with_alg(
            iana::AlgorithmEd25519,
            seed,
            public_key,
            kid,
        )
    }

    /// Creates an Ed25519 signer with an explicit compatible COSE identifier.
    pub fn ed25519_from_seed_and_public_key_with_alg(
        alg: i64,
        seed: &[u8],
        public_key: &[u8],
        kid: Option<Vec<u8>>,
    ) -> Result<Self, Error> {
        require_ed25519_alg(alg)?;
        let key = signature::Ed25519KeyPair::from_seed_and_public_key(seed, public_key)
            .map_err(|_| Error::custom("invalid Ed25519 key material"))?;
        Ok(Self {
            alg,
            kid,
            key: RingSigningKey::Ed25519(key),
        })
    }

    /// Creates an ES256 signer from PKCS#8 private-key bytes.
    pub fn es256_from_pkcs8(pkcs8: &[u8], kid: Option<Vec<u8>>) -> Result<Self, Error> {
        Self::ecdsa_from_pkcs8(
            iana::AlgorithmES256,
            &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            pkcs8,
            kid,
        )
    }

    /// Creates a fully specified ESP256 signer from PKCS#8 private-key bytes.
    pub fn esp256_from_pkcs8(pkcs8: &[u8], kid: Option<Vec<u8>>) -> Result<Self, Error> {
        Self::ecdsa_from_pkcs8(
            iana::AlgorithmESP256,
            &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            pkcs8,
            kid,
        )
    }

    /// Creates an ES384 signer from PKCS#8 private-key bytes.
    pub fn es384_from_pkcs8(pkcs8: &[u8], kid: Option<Vec<u8>>) -> Result<Self, Error> {
        Self::ecdsa_from_pkcs8(
            iana::AlgorithmES384,
            &signature::ECDSA_P384_SHA384_FIXED_SIGNING,
            pkcs8,
            kid,
        )
    }

    /// Creates a fully specified ESP384 signer from PKCS#8 private-key bytes.
    pub fn esp384_from_pkcs8(pkcs8: &[u8], kid: Option<Vec<u8>>) -> Result<Self, Error> {
        Self::ecdsa_from_pkcs8(
            iana::AlgorithmESP384,
            &signature::ECDSA_P384_SHA384_FIXED_SIGNING,
            pkcs8,
            kid,
        )
    }

    /// Creates an RSA signer from PKCS#8 private-key bytes.
    pub fn rsa_from_pkcs8(alg: i64, pkcs8: &[u8], kid: Option<Vec<u8>>) -> Result<Self, Error> {
        let padding = rsa_signing_algorithm(alg)?;
        let key_pair =
            rsa::KeyPair::from_pkcs8(pkcs8).map_err(|_| Error::custom("invalid RSA PKCS#8 key"))?;
        Ok(Self {
            alg,
            kid,
            key: RingSigningKey::Rsa { key_pair, padding },
        })
    }

    /// Creates an RSA signer from a DER-encoded PKCS#1 RSAPrivateKey.
    pub fn rsa_from_der(alg: i64, der: &[u8], kid: Option<Vec<u8>>) -> Result<Self, Error> {
        let padding = rsa_signing_algorithm(alg)?;
        let key_pair =
            rsa::KeyPair::from_der(der).map_err(|_| Error::custom("invalid RSA DER key"))?;
        Ok(Self {
            alg,
            kid,
            key: RingSigningKey::Rsa { key_pair, padding },
        })
    }

    /// Creates an ML-DSA signer from a 32-byte FIPS 204 / RFC 9964 seed.
    ///
    /// Available when the `crypto-aws-lc-rs` feature is enabled (including when
    /// combined with `crypto-ring`).
    #[cfg(feature = "crypto-aws-lc-rs")]
    pub fn ml_dsa_from_seed(alg: i64, seed: &[u8], kid: Option<Vec<u8>>) -> Result<Self, Error> {
        let signing_alg = ml_dsa_signing_algorithm(alg)?;
        if seed.len() != signing_alg.seed_len() {
            return Err(Error::custom(format!(
                "ML-DSA private seed must be {} bytes (RFC 9964 §4)",
                signing_alg.seed_len()
            )));
        }
        let key_pair = aws_lc_rs::signature::PqdsaKeyPair::from_seed(signing_alg, seed)
            .map_err(|_| Error::custom("invalid ML-DSA seed"))?;
        Ok(Self {
            alg,
            kid,
            key: RingSigningKey::MlDsa(key_pair),
        })
    }

    /// Creates an ML-DSA signer from PKCS#8 private-key bytes.
    #[cfg(feature = "crypto-aws-lc-rs")]
    pub fn ml_dsa_from_pkcs8(alg: i64, pkcs8: &[u8], kid: Option<Vec<u8>>) -> Result<Self, Error> {
        let signing_alg = ml_dsa_signing_algorithm(alg)?;
        let key_pair = aws_lc_rs::signature::PqdsaKeyPair::from_pkcs8(signing_alg, pkcs8)
            .map_err(|_| Error::custom("invalid ML-DSA PKCS#8 key"))?;
        Ok(Self {
            alg,
            kid,
            key: RingSigningKey::MlDsa(key_pair),
        })
    }

    /// Returns the public key as raw Ed25519 bytes, an uncompressed SEC1
    /// point for ECDSA, a PKCS#1 DER `RSAPublicKey` for RSA, or raw FIPS 204
    /// public-key bytes for ML-DSA.
    pub fn public_key(&self) -> Option<&[u8]> {
        match &self.key {
            RingSigningKey::Ed25519(key) => Some(key.public_key().as_ref()),
            RingSigningKey::Ecdsa(key) => Some(key.public_key().as_ref()),
            RingSigningKey::Rsa { key_pair, .. } => Some(key_pair.public_key().as_ref()),
            #[cfg(feature = "crypto-aws-lc-rs")]
            RingSigningKey::MlDsa(key) => {
                Some(aws_lc_rs::signature::KeyPair::public_key(key).as_ref())
            }
        }
    }

    /// Exports the *public* COSE_Key for this signer.
    ///
    /// The result carries the public parameters and permits verification with
    /// [`RingVerifier::from_cose_key`].
    pub fn to_cose_key(&self) -> Result<Key, Error> {
        match &self.key {
            RingSigningKey::Ed25519(key) => Ok(Key::ed25519_public(
                self.alg,
                key.public_key().as_ref(),
                self.kid.as_deref(),
            )),
            RingSigningKey::Ecdsa(key) => {
                ec2_public_cose_key(self.alg, key.public_key().as_ref(), self.kid.as_deref())
            }
            RingSigningKey::Rsa { key_pair, .. } => {
                let (n, e) = rsa_public_key_from_der(key_pair.public_key().as_ref())?;
                Ok(rsa_public_cose_key(self.alg, n, e, self.kid.as_deref()))
            }
            #[cfg(feature = "crypto-aws-lc-rs")]
            RingSigningKey::MlDsa(key) => Ok(Key::akp_verify_public(
                self.alg,
                aws_lc_rs::signature::KeyPair::public_key(key).as_ref(),
                self.kid.as_deref(),
            )),
        }
    }

    /// The configured COSE algorithm.
    pub fn algorithm(&self) -> i64 {
        self.alg
    }

    fn ed25519_from_cose_key(key: &Key, alg: i64) -> Result<Self, Error> {
        key.require_integer_kty(iana::KeyTypeOKP)?;
        key.require_integer_parameter(
            iana::OKPKeyParameterCrv,
            iana::EllipticCurveEd25519,
            "curve",
        )?;
        Self::ed25519_from_seed_and_public_key_with_alg(
            alg,
            key.required_bytes(iana::OKPKeyParameterD, "d")?,
            key.required_bytes(iana::OKPKeyParameterX, "x")?,
            key.kid_owned()?,
        )
    }

    fn ecdsa_from_cose_key(key: &Key, alg: i64) -> Result<Self, Error> {
        key.require_integer_kty(iana::KeyTypeEC2)?;
        let (curve, signing_algorithm, coordinate_len) = match alg {
            iana::AlgorithmES256 | iana::AlgorithmESP256 => (
                iana::EllipticCurveP_256,
                &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
                32,
            ),
            iana::AlgorithmES384 | iana::AlgorithmESP384 => (
                iana::EllipticCurveP_384,
                &signature::ECDSA_P384_SHA384_FIXED_SIGNING,
                48,
            ),
            _ => return Err(unsupported_alg("ECDSA signing", alg)),
        };
        key.require_integer_parameter(iana::EC2KeyParameterCrv, curve, "curve")?;
        let kid = key.kid_owned()?;
        let public_key = ec2_uncompressed_public_key(key, coordinate_len)?;
        let d = key.required_bytes(iana::EC2KeyParameterD, "d")?;
        // `ring` requires an RNG argument here; `aws-lc-rs` does not.
        #[cfg(feature = "crypto-ring")]
        let signing_key = signature::EcdsaKeyPair::from_private_key_and_public_key(
            signing_algorithm,
            d,
            &public_key,
            &rand::SystemRandom::new(),
        )
        .map_err(|_| Error::custom("invalid ECDSA key material"))?;
        #[cfg(all(feature = "crypto-aws-lc-rs", not(feature = "crypto-ring")))]
        let signing_key = signature::EcdsaKeyPair::from_private_key_and_public_key(
            signing_algorithm,
            d,
            &public_key,
        )
        .map_err(|_| Error::custom("invalid ECDSA key material"))?;
        Ok(Self {
            alg,
            kid,
            key: RingSigningKey::Ecdsa(signing_key),
        })
    }

    fn ecdsa_from_pkcs8(
        alg: i64,
        signing_algorithm: &'static signature::EcdsaSigningAlgorithm,
        pkcs8: &[u8],
        kid: Option<Vec<u8>>,
    ) -> Result<Self, Error> {
        // `ring` requires an RNG argument here; `aws-lc-rs` does not.
        #[cfg(feature = "crypto-ring")]
        let key = signature::EcdsaKeyPair::from_pkcs8(
            signing_algorithm,
            pkcs8,
            &rand::SystemRandom::new(),
        )
        .map_err(|_| Error::custom("invalid ECDSA PKCS#8 key"))?;
        #[cfg(all(feature = "crypto-aws-lc-rs", not(feature = "crypto-ring")))]
        let key = signature::EcdsaKeyPair::from_pkcs8(signing_algorithm, pkcs8)
            .map_err(|_| Error::custom("invalid ECDSA PKCS#8 key"))?;
        Ok(Self {
            alg,
            kid,
            key: RingSigningKey::Ecdsa(key),
        })
    }

    fn rsa_from_cose_key(key: &Key, alg: i64) -> Result<Self, Error> {
        key.require_integer_kty(iana::KeyTypeRSA)?;
        let padding = rsa_signing_algorithm(alg)?;
        // A COSE_Key carries the full RSA CRT parameter set, but the backends
        // disagree on how to ingest it: `ring` offers `from_components` while
        // `aws-lc-rs` only parses DER. Serialize the components into a PKCS#1
        // `RSAPrivateKey` DER, which `RsaKeyPair::from_der` accepts on both.
        let der = Zeroizing::new(rsa_pkcs1_private_key_der(key)?);
        let key_pair = rsa::KeyPair::from_der(der.as_slice())
            .map_err(|_| Error::custom("invalid RSA key material"))?;
        Ok(Self {
            alg,
            kid: key.kid_owned()?,
            key: RingSigningKey::Rsa { key_pair, padding },
        })
    }

    #[cfg(feature = "crypto-aws-lc-rs")]
    fn ml_dsa_from_cose_key(key: &Key, alg: i64) -> Result<Self, Error> {
        key.require_integer_kty(iana::KeyTypeAKP)?;
        let expected_pub = key.required_bytes(iana::AKPKeyParameterPub, "pub")?;
        let seed = key.required_bytes(iana::AKPKeyParameterPriv, "priv")?;
        let signer = Self::ml_dsa_from_seed(alg, seed, key.kid_owned()?)?;
        let derived_pub = signer
            .public_key()
            .expect("ML-DSA signer always exposes a public key");
        if expected_pub != derived_pub {
            return Err(Error::custom(
                "COSE_Key AKP pub does not match ML-DSA private seed (RFC 9964 §7.4)",
            ));
        }
        Ok(signer)
    }
}

impl Signer for RingSigner {
    fn alg(&self) -> Option<Label> {
        Some(self.alg.into())
    }

    fn kid(&self) -> Option<&[u8]> {
        self.kid.as_deref()
    }

    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, Error> {
        match &self.key {
            RingSigningKey::Ed25519(key) => Ok(key.sign(data).as_ref().to_vec()),
            RingSigningKey::Ecdsa(key) => {
                let rng = rand::SystemRandom::new();
                Ok(key
                    .sign(&rng, data)
                    .map_err(|_| Error::custom("ECDSA signing failed"))?
                    .as_ref()
                    .to_vec())
            }
            RingSigningKey::Rsa { key_pair, padding } => {
                let rng = rand::SystemRandom::new();
                // `ring` deprecates `public_modulus_len()` in favour of
                // `public().modulus_len()`; `aws-lc-rs` exposes only the former.
                #[cfg(feature = "crypto-ring")]
                let sig_len = key_pair.public().modulus_len();
                #[cfg(all(feature = "crypto-aws-lc-rs", not(feature = "crypto-ring")))]
                let sig_len = key_pair.public_modulus_len();
                let mut signature = vec![0; sig_len];
                key_pair
                    .sign(*padding, &rng, data, &mut signature)
                    .map_err(|_| Error::custom("RSA signing failed"))?;
                Ok(signature)
            }
            #[cfg(feature = "crypto-aws-lc-rs")]
            RingSigningKey::MlDsa(key) => {
                let mut signature = vec![0; key.algorithm().signature_len()];
                let written = key
                    .sign(data, &mut signature)
                    .map_err(|_| Error::custom("ML-DSA signing failed"))?;
                signature.truncate(written);
                Ok(signature)
            }
        }
    }
}

/// A built-in verifier for COSE_Sign and COSE_Sign1.
#[derive(Clone, Debug)]
pub struct RingVerifier {
    alg: i64,
    kid: Option<Vec<u8>>,
    key: RingVerificationKey,
}

#[derive(Clone, Debug)]
enum RingVerificationKey {
    Ed25519(Vec<u8>),
    Ecdsa(Vec<u8>),
    RsaComponents {
        n: Vec<u8>,
        e: Vec<u8>,
    },
    RsaDer(Vec<u8>),
    #[cfg(feature = "crypto-aws-lc-rs")]
    MlDsa(Vec<u8>),
}

impl RingVerifier {
    /// Creates a verifier from a COSE_Key.
    pub fn from_cose_key(key: &Key) -> Result<Self, Error> {
        key.require_any_operation(&[iana::KeyOperationVerify], "signature verification")?;
        let alg = key.required_integer_alg("crypto backend")?;
        match alg {
            iana::AlgorithmEdDSA | iana::AlgorithmEd25519 => {
                key.require_integer_kty(iana::KeyTypeOKP)?;
                key.require_integer_parameter(
                    iana::OKPKeyParameterCrv,
                    iana::EllipticCurveEd25519,
                    "curve",
                )?;
                Self::ed25519_with_alg(
                    alg,
                    key.required_bytes(iana::OKPKeyParameterX, "x")?,
                    key.kid_owned()?,
                )
            }
            iana::AlgorithmES256
            | iana::AlgorithmESP256
            | iana::AlgorithmES384
            | iana::AlgorithmESP384 => {
                key.require_integer_kty(iana::KeyTypeEC2)?;
                let (expected_curve, coordinate_len) =
                    if matches!(alg, iana::AlgorithmES256 | iana::AlgorithmESP256) {
                        (iana::EllipticCurveP_256, 32)
                    } else {
                        (iana::EllipticCurveP_384, 48)
                    };
                key.require_integer_parameter(iana::EC2KeyParameterCrv, expected_curve, "curve")?;
                Self::ecdsa(
                    alg,
                    &ec2_uncompressed_public_key(key, coordinate_len)?,
                    key.kid_owned()?,
                )
            }
            iana::AlgorithmRS256
            | iana::AlgorithmRS384
            | iana::AlgorithmRS512
            | iana::AlgorithmPS256
            | iana::AlgorithmPS384
            | iana::AlgorithmPS512 => {
                key.require_integer_kty(iana::KeyTypeRSA)?;
                Self::rsa_components(
                    alg,
                    key.required_bytes(iana::RSAKeyParameterN, "n")?,
                    key.required_bytes(iana::RSAKeyParameterE, "e")?,
                    key.kid_owned()?,
                )
            }
            #[cfg(feature = "crypto-aws-lc-rs")]
            iana::AlgorithmML_DSA_44 | iana::AlgorithmML_DSA_65 | iana::AlgorithmML_DSA_87 => {
                key.require_integer_kty(iana::KeyTypeAKP)?;
                Self::ml_dsa(
                    alg,
                    key.required_bytes(iana::AKPKeyParameterPub, "pub")?,
                    key.kid_owned()?,
                )
            }
            _ => Err(unsupported_alg("verification", alg)),
        }
    }

    /// Creates an Ed25519 verifier from the raw public key.
    pub fn ed25519(public_key: &[u8], kid: Option<Vec<u8>>) -> Result<Self, Error> {
        Self::ed25519_with_alg(iana::AlgorithmEd25519, public_key, kid)
    }

    /// Creates an Ed25519 verifier with an explicit compatible COSE identifier.
    pub fn ed25519_with_alg(
        alg: i64,
        public_key: &[u8],
        kid: Option<Vec<u8>>,
    ) -> Result<Self, Error> {
        require_ed25519_alg(alg)?;
        Ok(Self {
            alg,
            kid,
            key: RingVerificationKey::Ed25519(public_key.to_vec()),
        })
    }

    /// Creates an ECDSA verifier from a COSE algorithm and uncompressed SEC1 public key.
    pub fn ecdsa(alg: i64, public_key: &[u8], kid: Option<Vec<u8>>) -> Result<Self, Error> {
        ecdsa_verification_algorithm(alg)?;
        Ok(Self {
            alg,
            kid,
            key: RingVerificationKey::Ecdsa(public_key.to_vec()),
        })
    }

    /// Creates an RSA verifier from raw public modulus and exponent bytes.
    pub fn rsa_components(
        alg: i64,
        n: &[u8],
        e: &[u8],
        kid: Option<Vec<u8>>,
    ) -> Result<Self, Error> {
        rsa_verification_algorithm(alg)?;
        Ok(Self {
            alg,
            kid,
            key: RingVerificationKey::RsaComponents {
                n: n.to_vec(),
                e: e.to_vec(),
            },
        })
    }

    /// Creates an RSA verifier from a DER-encoded PKCS#1 RSAPublicKey.
    pub fn rsa_der(alg: i64, der: &[u8], kid: Option<Vec<u8>>) -> Result<Self, Error> {
        rsa_verification_algorithm(alg)?;
        Ok(Self {
            alg,
            kid,
            key: RingVerificationKey::RsaDer(der.to_vec()),
        })
    }

    /// Creates an ML-DSA verifier from raw FIPS 204 / RFC 9964 public-key bytes.
    ///
    /// Available when the `crypto-aws-lc-rs` feature is enabled (including when
    /// combined with `crypto-ring`).
    #[cfg(feature = "crypto-aws-lc-rs")]
    pub fn ml_dsa(alg: i64, public_key: &[u8], kid: Option<Vec<u8>>) -> Result<Self, Error> {
        let verification_alg = ml_dsa_verification_algorithm(alg)?;
        let expected_len = ml_dsa_signing_algorithm(alg)?.public_key_len();
        if public_key.len() != expected_len {
            return Err(Error::custom(format!(
                "ML-DSA public key must be {expected_len} bytes, got {}",
                public_key.len()
            )));
        }
        aws_lc_rs::signature::UnparsedPublicKey::new(verification_alg, public_key)
            .parse()
            .map_err(|_| Error::custom("invalid ML-DSA public key"))?;
        Ok(Self {
            alg,
            kid,
            key: RingVerificationKey::MlDsa(public_key.to_vec()),
        })
    }

    /// Exports this verifier as a public COSE_Key.
    ///
    /// The result round-trips through [`RingVerifier::from_cose_key`].
    pub fn to_cose_key(&self) -> Result<Key, Error> {
        match &self.key {
            RingVerificationKey::Ed25519(public_key) => Ok(Key::ed25519_public(
                self.alg,
                public_key,
                self.kid.as_deref(),
            )),
            RingVerificationKey::Ecdsa(public_key) => {
                ec2_public_cose_key(self.alg, public_key, self.kid.as_deref())
            }
            RingVerificationKey::RsaComponents { n, e } => {
                Ok(rsa_public_cose_key(self.alg, n, e, self.kid.as_deref()))
            }
            RingVerificationKey::RsaDer(der) => {
                let (n, e) = rsa_public_key_from_der(der)?;
                Ok(rsa_public_cose_key(self.alg, n, e, self.kid.as_deref()))
            }
            #[cfg(feature = "crypto-aws-lc-rs")]
            RingVerificationKey::MlDsa(public_key) => Ok(Key::akp_verify_public(
                self.alg,
                public_key,
                self.kid.as_deref(),
            )),
        }
    }

    /// The configured COSE algorithm.
    pub fn algorithm(&self) -> i64 {
        self.alg
    }
}

impl Verifier for RingVerifier {
    fn alg(&self) -> Option<Label> {
        Some(self.alg.into())
    }

    fn kid(&self) -> Option<&[u8]> {
        self.kid.as_deref()
    }

    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), Error> {
        match &self.key {
            RingVerificationKey::Ed25519(public_key) => {
                signature::UnparsedPublicKey::new(&signature::ED25519, public_key)
                    .verify(data, signature)
                    .map_err(|_| Error::verify("Ed25519 signature mismatch"))
            }
            RingVerificationKey::Ecdsa(public_key) => {
                let algorithm = ecdsa_verification_algorithm(self.alg)?;
                signature::UnparsedPublicKey::new(algorithm, public_key)
                    .verify(data, signature)
                    .map_err(|_| Error::verify("ECDSA signature mismatch"))
            }
            RingVerificationKey::RsaComponents { n, e } => {
                let algorithm = rsa_verification_algorithm(self.alg)?;
                let public_key = signature::RsaPublicKeyComponents { n, e };
                public_key
                    .verify(algorithm, data, signature)
                    .map_err(|_| Error::verify("RSA signature mismatch"))
            }
            RingVerificationKey::RsaDer(der) => {
                let algorithm = rsa_verification_algorithm(self.alg)?;
                signature::UnparsedPublicKey::new(algorithm, der)
                    .verify(data, signature)
                    .map_err(|_| Error::verify("RSA signature mismatch"))
            }
            #[cfg(feature = "crypto-aws-lc-rs")]
            RingVerificationKey::MlDsa(public_key) => {
                let algorithm = ml_dsa_verification_algorithm(self.alg)?;
                aws_lc_rs::signature::UnparsedPublicKey::new(algorithm, public_key)
                    .verify(data, signature)
                    .map_err(|_| Error::verify("ML-DSA signature mismatch"))
            }
        }
    }
}

fn hmac_algorithm(alg: i64) -> Result<(hmac::Algorithm, usize), Error> {
    match alg {
        iana::AlgorithmHMAC_256_64 => Ok((hmac::HMAC_SHA256, 8)),
        iana::AlgorithmHMAC_256_256 => Ok((hmac::HMAC_SHA256, 32)),
        iana::AlgorithmHMAC_384_384 => Ok((hmac::HMAC_SHA384, 48)),
        iana::AlgorithmHMAC_512_512 => Ok((hmac::HMAC_SHA512, 64)),
        _ => Err(unsupported_alg("HMAC", alg)),
    }
}

fn aead_algorithm(alg: i64) -> Result<&'static aead::Algorithm, Error> {
    match alg {
        iana::AlgorithmA128GCM => Ok(&aead::AES_128_GCM),
        iana::AlgorithmA256GCM => Ok(&aead::AES_256_GCM),
        iana::AlgorithmChaCha20Poly1305 => Ok(&aead::CHACHA20_POLY1305),
        _ => Err(unsupported_alg("AEAD", alg)),
    }
}

fn ecdsa_verification_algorithm(
    alg: i64,
) -> Result<&'static dyn signature::VerificationAlgorithm, Error> {
    match alg {
        iana::AlgorithmES256 | iana::AlgorithmESP256 => Ok(&signature::ECDSA_P256_SHA256_FIXED),
        iana::AlgorithmES384 | iana::AlgorithmESP384 => Ok(&signature::ECDSA_P384_SHA384_FIXED),
        _ => Err(unsupported_alg("ECDSA verification", alg)),
    }
}

fn rsa_signing_algorithm(alg: i64) -> Result<&'static dyn signature::RsaEncoding, Error> {
    match alg {
        iana::AlgorithmRS256 => Ok(&signature::RSA_PKCS1_SHA256),
        iana::AlgorithmRS384 => Ok(&signature::RSA_PKCS1_SHA384),
        iana::AlgorithmRS512 => Ok(&signature::RSA_PKCS1_SHA512),
        iana::AlgorithmPS256 => Ok(&signature::RSA_PSS_SHA256),
        iana::AlgorithmPS384 => Ok(&signature::RSA_PSS_SHA384),
        iana::AlgorithmPS512 => Ok(&signature::RSA_PSS_SHA512),
        _ => Err(unsupported_alg("RSA signing", alg)),
    }
}

fn rsa_verification_algorithm(alg: i64) -> Result<&'static RsaParameters, Error> {
    match alg {
        iana::AlgorithmRS256 => Ok(&signature::RSA_PKCS1_2048_8192_SHA256),
        iana::AlgorithmRS384 => Ok(&signature::RSA_PKCS1_2048_8192_SHA384),
        iana::AlgorithmRS512 => Ok(&signature::RSA_PKCS1_2048_8192_SHA512),
        iana::AlgorithmPS256 => Ok(&signature::RSA_PSS_2048_8192_SHA256),
        iana::AlgorithmPS384 => Ok(&signature::RSA_PSS_2048_8192_SHA384),
        iana::AlgorithmPS512 => Ok(&signature::RSA_PSS_2048_8192_SHA512),
        _ => Err(unsupported_alg("RSA verification", alg)),
    }
}

fn require_ed25519_alg(alg: i64) -> Result<(), Error> {
    if matches!(alg, iana::AlgorithmEd25519 | iana::AlgorithmEdDSA) {
        Ok(())
    } else {
        Err(unsupported_alg("Ed25519", alg))
    }
}

#[cfg(feature = "crypto-aws-lc-rs")]
fn ml_dsa_signing_algorithm(
    alg: i64,
) -> Result<&'static aws_lc_rs::signature::PqdsaSigningAlgorithm, Error> {
    match alg {
        iana::AlgorithmML_DSA_44 => Ok(&aws_lc_rs::signature::ML_DSA_44_SIGNING),
        iana::AlgorithmML_DSA_65 => Ok(&aws_lc_rs::signature::ML_DSA_65_SIGNING),
        iana::AlgorithmML_DSA_87 => Ok(&aws_lc_rs::signature::ML_DSA_87_SIGNING),
        _ => Err(unsupported_alg("ML-DSA signing", alg)),
    }
}

#[cfg(feature = "crypto-aws-lc-rs")]
fn ml_dsa_verification_algorithm(
    alg: i64,
) -> Result<&'static aws_lc_rs::signature::PqdsaVerificationAlgorithm, Error> {
    match alg {
        iana::AlgorithmML_DSA_44 => Ok(&aws_lc_rs::signature::ML_DSA_44),
        iana::AlgorithmML_DSA_65 => Ok(&aws_lc_rs::signature::ML_DSA_65),
        iana::AlgorithmML_DSA_87 => Ok(&aws_lc_rs::signature::ML_DSA_87),
        _ => Err(unsupported_alg("ML-DSA verification", alg)),
    }
}

/// Concatenates an EC2 key's `x`/`y` into an uncompressed SEC 1 point.
///
/// Each coordinate must be exactly `coordinate_len` bytes for the curve, so
/// a boundary-shifted `x`/`y` pair cannot pass as an aggregate-length match.
fn ec2_uncompressed_public_key(key: &Key, coordinate_len: usize) -> Result<Vec<u8>, Error> {
    let x = key.required_bytes(iana::EC2KeyParameterX, "x")?;
    let y = key.required_bytes(iana::EC2KeyParameterY, "y")?;
    if x.len() != coordinate_len || y.len() != coordinate_len {
        return Err(Error::custom(format!(
            "EC2 coordinates must be {coordinate_len} bytes, got x = {} and y = {}",
            x.len(),
            y.len()
        )));
    }
    let mut out = Vec::with_capacity(1 + x.len() + y.len());
    out.push(0x04);
    out.extend_from_slice(x);
    out.extend_from_slice(y);
    Ok(out)
}

/// Builds an EC2 public COSE_Key from an uncompressed SEC1 point
/// (`0x04 || x || y`), selecting the curve and fixed coordinate length from the
/// ECDSA `alg`. The key permits only verification.
fn ec2_public_cose_key(alg: i64, point: &[u8], kid: Option<&[u8]>) -> Result<Key, Error> {
    let (curve, coord_len) = match alg {
        iana::AlgorithmES256 | iana::AlgorithmESP256 => (iana::EllipticCurveP_256, 32),
        iana::AlgorithmES384 | iana::AlgorithmESP384 => (iana::EllipticCurveP_384, 48),
        _ => return Err(unsupported_alg("ECDSA", alg)),
    };
    // RFC 9053 EC2 keys use fixed-length field-element coordinates, so a valid
    // uncompressed point is exactly `0x04` followed by two `coord_len` halves.
    if point.first() != Some(&0x04) || point.len() != 1 + 2 * coord_len {
        return Err(Error::custom("invalid uncompressed EC public key"));
    }
    let mut key = Key::with_kty_alg(iana::KeyTypeEC2, alg, kid);
    key.insert(iana::EC2KeyParameterCrv, curve);
    key.insert(iana::EC2KeyParameterX, point[1..1 + coord_len].to_vec());
    key.insert(iana::EC2KeyParameterY, point[1 + coord_len..].to_vec());
    key.set_ops([iana::KeyOperationVerify]);
    Ok(key)
}

/// Builds an RSA public COSE_Key carrying `alg`, `n`, `e` and an optional
/// `kid`. The key permits only verification.
fn rsa_public_cose_key(alg: i64, n: &[u8], e: &[u8], kid: Option<&[u8]>) -> Key {
    let mut key = Key::with_kty_alg(iana::KeyTypeRSA, alg, kid);
    key.insert(iana::RSAKeyParameterN, n.to_vec());
    key.insert(iana::RSAKeyParameterE, e.to_vec());
    key.set_ops([iana::KeyOperationVerify]);
    key
}

/// Serializes an RSA COSE_Key's CRT components into a PKCS#1 `RSAPrivateKey`
/// DER document (RFC 8017 §A.1.2). Both crypto backends ingest this through
/// `RsaKeyPair::from_der`.
fn rsa_pkcs1_private_key_der(key: &Key) -> Result<Vec<u8>, Error> {
    // Field order is fixed by the ASN.1 `RSAPrivateKey` SEQUENCE.
    let fields = [
        key.required_bytes(iana::RSAKeyParameterN, "n")?,
        key.required_bytes(iana::RSAKeyParameterE, "e")?,
        key.required_bytes(iana::RSAKeyParameterD, "d")?,
        key.required_bytes(iana::RSAKeyParameterP, "p")?,
        key.required_bytes(iana::RSAKeyParameterQ, "q")?,
        key.required_bytes(iana::RSAKeyParameterDP, "dP")?,
        key.required_bytes(iana::RSAKeyParameterDQ, "dQ")?,
        key.required_bytes(iana::RSAKeyParameterQInv, "qInv")?,
    ];

    let mut body = Zeroizing::new(Vec::new());
    der_unsigned_integer(&[0], &mut body); // version: 0 (two-prime)
    for field in fields {
        der_unsigned_integer(field, &mut body);
    }

    let mut der = Vec::with_capacity(body.len() + 4);
    der.push(0x30); // SEQUENCE
    der_length(body.len(), &mut der);
    der.extend_from_slice(body.as_slice());
    Ok(der)
}

/// Appends a DER `INTEGER` TLV holding the unsigned big-endian magnitude `value`.
fn der_unsigned_integer(value: &[u8], out: &mut Vec<u8>) {
    // DER integers are minimally encoded: drop leading zero bytes, keeping one.
    let mut magnitude = value;
    while magnitude.len() > 1 && magnitude[0] == 0 {
        magnitude = &magnitude[1..];
    }
    out.push(0x02); // INTEGER
                    // A leading zero keeps magnitudes with the high bit set positive.
    if magnitude.first().is_some_and(|&b| b & 0x80 != 0) {
        der_length(magnitude.len() + 1, out);
        out.push(0x00);
    } else {
        der_length(magnitude.len(), out);
    }
    out.extend_from_slice(magnitude);
}

/// Appends DER definite-form length octets for `len`.
fn der_length(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
        return;
    }
    let be = len.to_be_bytes();
    let first = be.iter().position(|&b| b != 0).unwrap_or(be.len() - 1);
    let bytes = &be[first..];
    out.push(0x80 | bytes.len() as u8);
    out.extend_from_slice(bytes);
}

/// Parses a PKCS#1 `RSAPublicKey` DER (RFC 8017 §A.1.1),
/// `SEQUENCE { modulus INTEGER, publicExponent INTEGER }`, returning the
/// unsigned big-endian magnitudes of `n` and `e`.
fn rsa_public_key_from_der(der: &[u8]) -> Result<(&[u8], &[u8]), Error> {
    let invalid = || Error::custom("invalid RSA public key DER");
    let (seq, trailing) = der_take_tlv(der, 0x30).ok_or_else(invalid)?;
    if !trailing.is_empty() {
        return Err(invalid());
    }
    let (n, rest) = der_take_tlv(seq, 0x02).ok_or_else(invalid)?;
    let (e, rest) = der_take_tlv(rest, 0x02).ok_or_else(invalid)?;
    if !rest.is_empty() {
        return Err(invalid());
    }
    Ok((
        der_integer_magnitude(n).ok_or_else(invalid)?,
        der_integer_magnitude(e).ok_or_else(invalid)?,
    ))
}

/// Reads one DER TLV whose tag must equal `tag`, returning `(contents, rest)`
/// where `rest` is the bytes following the value. Returns `None` on any
/// malformation.
fn der_take_tlv(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (&first, rest) = input.split_first()?;
    if first != tag {
        return None;
    }
    let (len, rest) = der_read_length(rest)?;
    if rest.len() < len {
        return None;
    }
    Some(rest.split_at(len))
}

/// Reads DER definite-form length octets, returning `(length, rest)`. Rejects
/// the indefinite form and lengths that would overflow `usize`.
fn der_read_length(input: &[u8]) -> Option<(usize, &[u8])> {
    let (&first, rest) = input.split_first()?;
    if first < 0x80 {
        return Some((first as usize, rest));
    }
    let count = (first & 0x7f) as usize;
    if count == 0 || count > std::mem::size_of::<usize>() || rest.len() < count {
        return None;
    }
    let (bytes, rest) = rest.split_at(count);
    if bytes[0] == 0 || (count == 1 && bytes[0] < 0x80) {
        return None;
    }
    let mut len = 0usize;
    for &b in bytes {
        len = (len << 8) | b as usize;
    }
    Some((len, rest))
}

/// Strips a DER sign byte (a single leading `0x00`) to yield the unsigned
/// big-endian magnitude used by COSE RSA parameters.
fn der_integer_magnitude(bytes: &[u8]) -> Option<&[u8]> {
    match bytes {
        [0, 0x80..=0xff, ..] => Some(&bytes[1..]),
        [1..=0x7f, ..] => Some(bytes),
        _ => None,
    }
}

fn unsupported_alg(operation: &str, alg: i64) -> Error {
    Error::custom(format!(
        "unsupported {operation} algorithm {} for the built-in crypto backend",
        Label::from(alg)
    ))
}

/// Backend-neutral alias for [`RingSigner`].
pub type BackendSigner = RingSigner;
/// Backend-neutral alias for [`RingVerifier`].
pub type BackendVerifier = RingVerifier;
/// Backend-neutral alias for [`RingMacer`].
pub type BackendMacer = RingMacer;
/// Backend-neutral alias for [`RingEncryptor`].
pub type BackendEncryptor = RingEncryptor;

#[cfg(test)]
mod tests {
    use super::{
        der_length, der_unsigned_integer, ec2_public_cose_key, rsa_pkcs1_private_key_der,
        rsa_public_key_from_der,
    };
    use crate::{iana, Key};

    #[test]
    fn der_length_uses_minimal_definite_form() {
        let cases: &[(usize, &[u8])] = &[
            (0, &[0x00]),
            (5, &[0x05]),
            (127, &[0x7f]),
            (128, &[0x81, 0x80]),
            (200, &[0x81, 0xc8]),
            (257, &[0x82, 0x01, 0x01]),
        ];
        for (len, expected) in cases {
            let mut out = Vec::new();
            der_length(*len, &mut out);
            assert_eq!(out, *expected, "length {len}");
        }
    }

    #[test]
    fn der_unsigned_integer_is_minimal_and_positive() {
        let cases: &[(&[u8], &[u8])] = &[
            // version 0
            (&[0x00], &[0x02, 0x01, 0x00]),
            // no high bit: encoded verbatim
            (&[0x7f], &[0x02, 0x01, 0x7f]),
            // high bit set: 0x00 prepended to stay positive
            (&[0x80], &[0x02, 0x02, 0x00, 0x80]),
            // redundant leading zeros are stripped to the minimal magnitude
            (&[0x00, 0x00, 0x01], &[0x02, 0x01, 0x01]),
            // stripped down to a single high-bit byte, which is then padded
            (&[0x00, 0xb6], &[0x02, 0x02, 0x00, 0xb6]),
        ];
        for (value, expected) in cases {
            let mut out = Vec::new();
            der_unsigned_integer(value, &mut out);
            assert_eq!(out, *expected, "value {value:02x?}");
        }
    }

    #[test]
    fn rsa_pkcs1_der_wraps_components_in_a_sequence() {
        let mut key = Key::new();
        key.set_kty(iana::KeyTypeRSA);
        for label in [
            iana::RSAKeyParameterN,
            iana::RSAKeyParameterE,
            iana::RSAKeyParameterD,
            iana::RSAKeyParameterP,
            iana::RSAKeyParameterQ,
            iana::RSAKeyParameterDP,
            iana::RSAKeyParameterDQ,
            iana::RSAKeyParameterQInv,
        ] {
            key.insert(label, vec![0x01u8]);
        }

        let der = rsa_pkcs1_private_key_der(&key).unwrap();
        // SEQUENCE { version 0, then the eight single-byte INTEGERs }.
        let mut expected = vec![0x30, 0x1b, 0x02, 0x01, 0x00];
        for _ in 0..8 {
            expected.extend_from_slice(&[0x02, 0x01, 0x01]);
        }
        assert_eq!(der, expected);

        // A missing component is a clear error rather than a malformed DER.
        let mut incomplete = Key::new();
        incomplete.set_kty(iana::KeyTypeRSA);
        incomplete.insert(iana::RSAKeyParameterN, vec![0x01u8]);
        assert!(rsa_pkcs1_private_key_der(&incomplete).is_err());
    }

    #[test]
    fn rsa_public_key_from_der_extracts_minimal_magnitudes() {
        // SEQUENCE { INTEGER 0x00B6 (sign-padded), INTEGER 0x010001 }.
        let der = &[
            0x30, 0x09, // SEQUENCE, length 9
            0x02, 0x02, 0x00, 0xb6, // INTEGER n = 0xB6 with DER sign byte
            0x02, 0x03, 0x01, 0x00, 0x01, // INTEGER e = 65537
        ];
        let (n, e) = rsa_public_key_from_der(der).unwrap();
        // The sign byte is stripped back to the unsigned magnitude.
        assert_eq!(n, vec![0xb6]);
        assert_eq!(e, vec![0x01, 0x00, 0x01]);

        // Trailing garbage, a wrong outer tag and a truncated value are rejected.
        let mut trailing = der.to_vec();
        trailing.push(0x00);
        assert!(rsa_public_key_from_der(&trailing).is_err());
        assert!(rsa_public_key_from_der(&[0x31, 0x00]).is_err());
        assert!(rsa_public_key_from_der(&[0x30, 0x05, 0x02, 0x02, 0x00]).is_err());
        for invalid in [
            "3006020180020103",   // negative modulus
            "3006020100020103",   // zero modulus
            "30050200020103",     // empty modulus
            "300702020001020103", // redundant sign byte
            "308106020101020103", // non-minimal length
        ] {
            let der = hex::decode(invalid).unwrap();
            let verifier = super::RingVerifier::rsa_der(iana::AlgorithmRS256, &der, None).unwrap();
            assert!(verifier.to_cose_key().is_err());
        }
    }

    #[test]
    fn ec2_public_cose_key_splits_fixed_length_coordinates() {
        // 0x04 || x(32) || y(32) for a P-256 point.
        let mut point = vec![0x04];
        point.extend_from_slice(&[0xaa; 32]);
        point.extend_from_slice(&[0xbb; 32]);
        let key = ec2_public_cose_key(iana::AlgorithmES256, &point, Some(b"p256")).unwrap();

        assert_eq!(key.kty().unwrap(), Some(iana::KeyTypeEC2.into()));
        assert_eq!(key.alg().unwrap(), Some(iana::AlgorithmES256.into()));
        assert_eq!(key.kid().unwrap(), Some(&b"p256"[..]));
        assert_eq!(
            key.get_label(iana::EC2KeyParameterCrv).unwrap(),
            Some(iana::EllipticCurveP_256.into())
        );
        assert_eq!(
            key.get_bytes(iana::EC2KeyParameterX).unwrap(),
            Some(&[0xaa; 32][..])
        );
        assert_eq!(
            key.get_bytes(iana::EC2KeyParameterY).unwrap(),
            Some(&[0xbb; 32][..])
        );

        // A point whose length does not match the curve is rejected, as is a
        // point without the uncompressed `0x04` prefix or an unknown algorithm.
        assert!(ec2_public_cose_key(iana::AlgorithmES256, &point[..64], None).is_err());
        let mut compressed = point.clone();
        compressed[0] = 0x02;
        assert!(ec2_public_cose_key(iana::AlgorithmES256, &compressed, None).is_err());
        assert!(ec2_public_cose_key(iana::AlgorithmEdDSA, &point, None).is_err());
    }
}
