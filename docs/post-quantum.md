# Post-Quantum Cryptography Support in `cose2`

This document describes how `cose2` (and its companion crate `sd-cwt`) supports
IETF COSE post-quantum cryptography (PQC) specifications, how to choose and
configure PQC backends, and what protocol rules and roadmap items apply.

`cose2` preserves its core design invariants across all PQC extensions:

- **Zero cryptographic dependencies by default** (`default = []`). All PQC wire
  structures, key validation, thumbprint canonicalization, Hash Envelope
  helpers, and COSE-HPKE abstractions live in the crypto-free core crate.
- **Safe Rust only** (`#![forbid(unsafe_code)]`) with MSRV **1.89**.
- **IANA assignments.** For COSE algorithms and parameters, `cose2::iana`
  follows the published registry. Provisional values used by the HPKE draft
  are supplied by callers and appear in the draft test fixtures. [IANA COSE registry][iana-cose]

---

## 1. Standards Coverage Matrix

This matrix covers `cose2 1.0.0` and `sd-cwt 1.0.0`. Draft status was checked on 2026-11-30.

| Specification | IETF / IANA Status | Scope | `cose2` Support |
| --- | --- | --- | --- |
| **[RFC 9964][rfc9964]** (`ML-DSA` & `AKP`) | Standards Track RFC (final IANA assignments: `alg -48/-49/-50`, `kty 7`, `pub -1`, `priv -2`) | ML-DSA-44/65/87 pure signatures, `AKP` key type, AKP thumbprints, Appendix A.2 CBOR vectors | **Supported** — `iana`, `Key` AKP APIs/validation, `crypto-ml-dsa` (pure Rust) and `crypto-aws-lc-rs` (additive) |
| **[RFC 9679][rfc9679]** (`COSE Key Thumbprint`) | Standards Track RFC | Deterministic CBOR key thumbprints (`OKP`, uncompressed `EC2`, `RSA`, `Symmetric`, `HSS-LMS`, and `AKP` via RFC 9964 §6) | **Supported** — `Key::thumbprint_input`, `Key::thumbprint_with`, `Key::thumbprint_sha256` |
| **[RFC 9995][rfc9995]** (`COSE Hash Envelope`) | Standards Track RFC (final IANA headers: `258`, `259`, `260`) | Standard COSE-layer digest signing/MACing for large or remote preimages under pure PQC signatures | **Supported** — `HashEnvelope`, `Header` accessors, `message.hash_envelope()` |
| **[RFC 9864][rfc9864]** (Fully-Specified Algorithms) | Standards Track RFC | Fully specified algorithm identifiers required for PQC and SD-CWT profiles | **Supported** — `iana`, built-in providers, and `sd-cwt` validator |
| **[`draft-ietf-cose-hpke-27`][cose-hpke]** | Submitted to IESG (IANA labels `ek` / `psk_id` and suite IDs still `TBD`) | Integrated Encryption (`COSE_Encrypt0`) and Key Encryption (`COSE_Encrypt` + `COSE_Recipient` with `Recipient_structure`) | **Protocol abstraction supported** — `HpkeHeaderLabels`, `HpkeSealer`, `HpkeOpener`, `HpkeRecipientStructure`, sync & two-step async APIs (caller supplies draft labels until IANA finalizes) |
| [`draft-ietf-cose-sphincs-plus`][cose-slh-dsa] (`SLH-DSA`) | IETF Last Call (draft placeholders `-51/-52` conflict with RFC 9864 `ESP384/ESP512`) | Stateless hash-based signatures (`SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s`) using `AKP` | **Planned** — awaiting COSE assignments and provider integration |
| [`draft-ietf-cose-hpke-pq-pqt`][cose-hpke-pq] | Active WG draft (`TBD`) | PQ and PQ/T hybrid HPKE suites (`MLKEM768-X25519`, `MLKEM768-P256`, `MLKEM1024-P384`, `ML-KEM-512/768/1024`) | **Planned** — protocol layer ready via COSE-HPKE traits; awaiting IANA suite IDs |
| [`draft-ietf-jose-pq-composite-sigs`][composite-sigs] | Active WG draft for JOSE and COSE. [RFC 10073][rfc10073] specifies Composite ML-DSA for X.509. | PQ/T hybrid composite signatures (`ML-DSA` + `ECDSA`/`Ed25519`) using a single `AKP` key and signature `bstr` | **Planned** — awaiting COSE algorithm assignments |
| [`draft-ietf-cose-falcon`][cose-falcon] (`FN-DSA`) | Active WG draft (awaiting NIST FIPS 206) | Compact lattice signatures (`FN-DSA-512`, `FN-DSA-1024`) using `AKP` | **Tracked** — awaiting FIPS 206 and IANA assignments |
| [`draft-ietf-cose-pqc-kem`][cose-pqc-kem] | Early WG draft (all suites marked `Recommended: No`) | Native non-HPKE `COSE_Encrypt` ML-KEM with `KMAC256` | **Tracked** — secondary path behind COSE-HPKE |

> **Why unassigned draft numbers are excluded from `cose2::iana`:** CI runs
> `scripts/check_iana_algorithms.py` against the live IANA `cose.xml` snapshot
> across six registries (`algorithms`, `header-parameters`,
> `header-algorithm-parameters`, `key-common-parameters`, `key-type`, and
> `key-type-parameters`). Drafts
> actively collide on tentative values (for example, `cose-sphincs-plus-11`
> lists `-51/-52` which are already assigned to `ESP384`/`ESP512`, and
> `cose-falcon` overlaps with `pq-composite-sigs` on `-54/-55`). Keeping
> unassigned values out of `iana` avoids silent breaking changes.

---

## 2. ML-DSA Signatures (RFC 9964 / FIPS 204)

`cose2` supports all three NIST FIPS 204 / RFC 9964 ML-DSA parameter sets:

| Algorithm | `iana` Constant | Wire ID | Public Key (`pub`) | Private Seed (`priv`) | Signature Size |
| --- | --- | --- | --- | --- | --- |
| `ML-DSA-44` | `iana::AlgorithmML_DSA_44` | `-48` | 1,312 B | 32 B | 2,420 B |
| `ML-DSA-65` | `iana::AlgorithmML_DSA_65` | `-49` | 1,952 B | 32 B | 3,309 B |
| `ML-DSA-87` | `iana::AlgorithmML_DSA_87` | `-50` | 2,592 B | 32 B | 4,627 B |

Per RFC 9964 §5 and §7.2, COSE ML-DSA uses **pure ML-DSA only** with an empty
context string (`ctx = ""`). Pre-hash `HashML-DSA` modes are not registered for
COSE; use [COSE Hash Envelope (RFC 9995)](#4-cose-hash-envelope-rfc-9995) when
signing large or remote payloads by digest.

### 2.1 Dual-Track Crypto Backends

`cose2` provides two interoperable ML-DSA implementations behind optional
feature flags, in addition to the always-available `Signer` / `Verifier` traits
for custom or HSM/KMS providers:

| Feature Flag | Module & Types | Underlying Crate | Characteristics |
| --- | --- | --- | --- |
| `crypto-ml-dsa` | `cose2::ml_dsa::{MlDsaSigner, MlDsaVerifier, MlDsaSigningMode}` | `ml-dsa` (`0.1`) | Standalone **pure Rust**, with **hedged** (default) and **deterministic** signing. The feature enables `getrandom`. Wasm builds need a compatible entropy backend for hedged signing. [Target support][getrandom] |
| `crypto-aws-lc-rs` | `cose2::crypto::{RingSigner, RingVerifier}` (also aliased as `BackendSigner` / `BackendVerifier`) | `aws-lc-rs` (`>= 1.20`) | Native AWS-LC backend sharing the unified classical + PQC provider surface (`ml_dsa_from_seed`, `ml_dsa_from_pkcs8`, `ml_dsa`, `from_cose_key`). |

**Cargo feature additivity:** When both `crypto-ring` and `crypto-aws-lc-rs`
are enabled in the same dependency graph (for example under `--all-features`),
`crypto-ring` continues to handle classical algorithms while `crypto-aws-lc-rs`
**additively** enables ML-DSA-44/65/87 on `RingSigner` / `RingVerifier`. When
only `crypto-ring` is enabled, ML-DSA returns an explicit unsupported-algorithm
error because `ring` does not implement PQC.

Both backends derive byte-identical FIPS 204 public keys from the same 32-byte
seed and verify each other's signatures across all three parameter sets.

### 2.2 Hedged vs. Deterministic Signing

- **Pure-Rust (`crypto-ml-dsa`)**: `MlDsaSigner` defaults to
  `MlDsaSigningMode::Hedged` (FIPS 204 hedged/randomized signing using OS
  entropy via `getrandom`), which provides stronger resilience against fault
  and side-channel attacks. Applications that need reproducible signatures or
  have no signing-time RNG can enable deterministic signing via:
  - `signer.with_deterministic(true)`
  - `signer.with_signing_mode(MlDsaSigningMode::Deterministic)`
  - `signer.sign_deterministic(data)` (direct one-off call without changing the
    configured mode; `signer.sign_hedged(data)` is also available directly).
- **`aws-lc-rs` (`crypto-aws-lc-rs`)**: uses randomized ML-DSA signing via
  `aws_lc_rs::signature::PqdsaKeyPair::sign`.

### 2.3 Example: Signing and Verifying `COSE_Sign1` with ML-DSA

Enable `crypto-ml-dsa` for the pure-Rust example. [Runnable source](../examples/sign1_ml_dsa.rs)

```rust
use cose2::{
    iana,
    ml_dsa::{MlDsaSigner, MlDsaVerifier},
    Sign1Message,
};

// Use a cryptographically secure random 32-byte seed in production.
let seed = [0x42u8; 32];

// Default hedged signing:
let signer =
    MlDsaSigner::from_seed(iana::AlgorithmML_DSA_65, &seed, Some(b"pqc-1".to_vec()))?;
let public_key = signer.to_cose_key()?;

let mut msg = Sign1Message::new(Some(b"Post-quantum COSE payload".to_vec()));
let encoded = msg.sign_and_encode(&signer, Some(b"aad"))?;

let verifier = MlDsaVerifier::from_cose_key(&public_key)?;
let verified = Sign1Message::verify_and_decode(&verifier, &encoded, Some(b"aad"))?;
assert_eq!(
    verified.payload.as_deref(),
    Some(&b"Post-quantum COSE payload"[..])
);

// Deterministic signing when reproducible output is required:
let det_signer = signer.with_deterministic(true);
let mut det_msg = Sign1Message::new(Some(b"Reproducible".to_vec()));
let det_encoded = det_msg.sign_and_encode(&det_signer, None)?;
Sign1Message::verify_and_decode(&verifier, &det_encoded, None)?;
```

With `features = ["crypto-aws-lc-rs"]`:

```rust
use cose2::{
    crypto::{BackendSigner, BackendVerifier},
    iana, Sign1Message,
};

let seed = [0x42u8; 32];
let signer =
    BackendSigner::ml_dsa_from_seed(iana::AlgorithmML_DSA_65, &seed, Some(b"pqc-1".to_vec()))?;
let verifier = BackendVerifier::from_cose_key(&signer.to_cose_key()?)?;

let mut msg = Sign1Message::new(Some(b"Post-quantum COSE payload".to_vec()));
let encoded = msg.sign_and_encode(&signer, None)?;
Sign1Message::verify_and_decode(&verifier, &encoded, None)?;
```

For HSM or KMS signing, pass `Some(iana::AlgorithmML_DSA_65.into())` to
`Sign1Message::prepare_signature`, sign the returned bytes, then call
`set_signature`. For `SignMessage`, pass one `Signature::with_alg_kid(...)`
per signer to `prepare_signatures` and attach the results with `set_signatures`.

---

## 3. `AKP` Keys (RFC 9964 §3) & COSE Key Thumbprints (RFC 9679)

### 3.1 Algorithm Key Pair (`AKP`, `kty = 7`)

RFC 9964 uses the `AKP` key type for all three COSE ML-DSA algorithms. This
example shows the fields of a private ML-DSA-65 key.

```cbor
{
  / kty  /  1: 7,       / KeyTypeAKP /
  / kid  /  2: h'...',  / optional identifier, e.g. a SHA-256 key thumbprint /
  / alg  /  3: -49,     / REQUIRED; binds the key to one algorithm /
  / pub  / -1: h'...',  / REQUIRED; raw algorithm public key /
  / priv / -2: h'...'   / OPTIONAL; 32-byte seed for ML-DSA, absent in public keys /
}
```

`cose2::Key` provides `Key::akp_public`, `Key::akp_private`, `Key::akp_pub`,
and `Key::akp_priv`, and enforces the following invariants:

- **Wire validation.** `Key::akp_pub` and `Key::akp_priv` check `kty` before
  reading labels `-1` and `-2`, which other key types also use. `Key::from_slice`
  and `Key::to_vec` require an AKP `alg`, a nonempty `pub` byte string, and a
  nonempty byte string for `priv` when present. For ML-DSA they also enforce
  the public-key and seed sizes in section 2, including in the default build.
- **Provider import.** Both backends enforce `key_ops` when present. Signing
  requires `priv` and a byte-for-byte match between `pub` and the public key
  derived from the seed. Verification requires `pub` and accepts a public-only
  key. [RFC 9964 §§4–5][rfc9964]
- **Key export.** `Key` and `MlDsaSigner` omit key material from `Debug` output.
  `MlDsaSigner` uses `Zeroizing` for its temporary `Seed`. Both ML-DSA signers'
  `to_cose_key()` methods export public-only verification keys. Serializing a
  private `Key` with `Key::to_vec()` includes its private material.

### 3.2 COSE Key Thumbprints (RFC 9679 & RFC 9964 §6)

The RFC 9964 examples use a 32-byte SHA-256 thumbprint as `kid`. An application
can also put the thumbprint in the `ckt` member of a CWT `cnf` claim when the
recipient can resolve it to the key. [RFC 9679 §5.6][ckt]

`Key` exposes three thumbprint methods:

- `Key::thumbprint_input(&self) -> Result<Vec<u8>, Error>` — **crypto-free**,
  produces the RFC 8949 §4.2.1 deterministic CBOR map containing only the
  required parameters for the key type. Optional `kid` and `key_ops` are
  excluded. The input for a symmetric key contains the secret `k` itself.
  - `OKP (1)`: `{1, -1 (crv), -2 (x)}`
  - `EC2 (2)`: `{1, -1 (crv), -2 (x), -3 (y)}` (rejects compressed `y: bool`
    per RFC 9679 §4.2)
  - `RSA (3)`: `{1, -1 (n), -2 (e)}`
  - `Symmetric (4)`: `{1, -1 (k)}`
  - `HSS-LMS (5)`: `{1, -1 (pub)}`
  - `AKP (7)`: `{1, 3 (alg), -1 (pub)}` (RFC 9964 §6)
- `Key::thumbprint_with<F, T>(&self, hash: F) -> Result<T, Error>` — applies
  any caller-supplied hash function to `thumbprint_input()`.
- `Key::thumbprint_sha256(&self) -> Result<[u8; 32], Error>` — convenience
  SHA-256 helper available when `crypto-ring` or `crypto-aws-lc-rs` is enabled.

---

## 4. COSE Hash Envelope (RFC 9995)

RFC 9964 specifies pure ML-DSA signatures. A COSE Hash Envelope carries a
digest as the signed or MACed payload. This lets applications process large
files or remote resources without putting the full preimage in the message.

`cose2` provides:

- IANA header constants: `HeaderParameterPayloadHashAlg (258)`,
  `HeaderParameterPreimageContentType (259)`, and
  `HeaderParameterPayloadLocation (260)`.
- Typed `Header` accessors (`payload_hash_alg`, `preimage_content_type`,
  `payload_location`, and matching setters).
- `HashEnvelope` builder/validator (`apply_to_protected`, `from_headers`) and
  `message.hash_envelope()` on `Sign1Message`, `SignMessage`, `Mac0Message`,
  and `MacMessage`.

The helper enforces the RFC 9995 header placement rules and checks the selected
hash algorithm. [RFC 9995 §4](https://www.rfc-editor.org/rfc/rfc9995.html#section-4)

- `payload-hash-alg (258)` must be present in `protected` and absent from
  `unprotected`. The helper accepts hash identifiers recognized by `cose2`.
- `preimage-content-type (259)` and `payload-location (260)` may appear only in
  `protected` and are rejected if placed in `unprotected`.
- `content type (3)` is forbidden in both `protected` and `unprotected` to
  prevent confusing the digest payload with the preimage format.
- Labels `258..=260` are intentionally **not** auto-included in
  `is_understood_header`: if a sender lists `258` in `crit`, verifiers that do
  not explicitly declare understanding of Hash Envelopes fail closed instead of
  mistaking a digest for raw content.
- Applying a new descriptor removes omitted optional parameters. If `crit`
  still names one of them, the update fails and preserves the original header.
- Applications remain responsible for computing the preimage digest with
  `envelope.hash_alg` and verifying that it matches the verified COSE payload.

This example uses the application's `sha2 = "0.11"` dependency.

```rust
use cose2::{iana, HashEnvelope, Sign1Message};
use sha2::{Digest, Sha256};

let envelope = HashEnvelope::new(iana::AlgorithmSHA_256)
    .with_preimage_content_type("text/plain")
    .with_payload_location("https://example.org/artifact.txt");

let preimage_digest = Sha256::digest(b"release manifest").to_vec();
let mut msg = Sign1Message::new(Some(preimage_digest));
envelope.apply_to_protected(&mut msg.protected)?;
assert_eq!(msg.hash_envelope()?, envelope);

// Sign with any Signer (e.g. MlDsaSigner), then on the verifier side:
// let decoded = Sign1Message::verify_and_decode(&verifier, &wire, None)?;
// let verified_envelope = decoded.hash_envelope()?;
```

---

## 5. COSE-HPKE Protocol Abstraction (`draft-ietf-cose-hpke-27`)

`cose2 1.0.0` implements the COSE message layer of draft-27. The application
supplies the HPKE ciphersuite and single-shot Seal/Open implementation. PQ and
PQ/T hybrid ciphersuite registrations are tracked separately. [COSE-HPKE draft-27][cose-hpke] · [PQ and hybrid registrations][cose-hpke-pq]

- **Header labels.** Pass the agreed `ek` and `psk_id` labels to
  `HpkeHeaderLabels::new`. Draft-27 examples use `(-4, -5)`. Validation
  rejects equal labels and collisions with reserved or registered non-HPKE COSE
  header parameters.
- **Provider inputs.** A declared `alg` goes in `protected`. Both parties can
  agree on the suite out of band and omit `alg`. Base mode omits `psk_id`.
  PSK mode requires a nonempty `psk_id` in `protected`. When the provider and
  the message both supply a `kid`, the values must match. Seal returns a
  nonempty encapsulated key (`ek` in `unprotected`) and nonempty ciphertext.
- **Integrated Encryption (`Encrypt0Message`).** The `hpke_encrypt*` and
  `hpke_decrypt*` methods support embedded and detached ciphertext. For external
  crypto, use `prepare_hpke_encryption` and `set_hpke_ciphertext`, or
  `prepare_hpke_decryption` / `prepare_hpke_decryption_with_crit`. The HPKE AAD
  is `Enc_structure("Encrypt0", protected_raw, external_aad)`. HPKE derives its
  nonce internally and rejects `IV` and `Partial IV` on this layer.
- **Key Encryption (`EncryptMessage` + `Recipient`)**:
  - `HpkeRecipientStructure` models `["HPKE Recipient", next_layer_alg,
    recipient_protected_header, recipient_extra_info]` (`draft-ietf-cose-hpke-27`
    §3.3.1), serializes using RFC 8949 §4.2.1 deterministic CBOR, and preserves
    wire-decoded `protected_raw` bytes verbatim so non-canonical encodings still
    decrypt.
  - Sync: `Recipient::hpke_encrypt_cek` / `hpke_decrypt_cek`.
  - Two-step / async: `Recipient::prepare_hpke_cek_encryption` /
    `set_hpke_encrypted_cek` / `prepare_hpke_cek_decryption` /
    `hpke_recipient_structure`.
  - When adding a provider's `kid`, the sender puts it in `protected`. An
    existing matching `kid` keeps its original bucket. `next_layer_alg` must
    identify the algorithm that uses the recovered CEK. HPKE recipients are leaves.
  - Keep the same labels and `kid` through a two-step Seal. Encoding a recipient
    succeeds once `set_hpke_encrypted_cek` attaches the result.
  - `RecipientAlgorithmClass` includes `HpkeKeyEncryption`. The registry-based
    `algorithm_class()` returns `None` for provisional suite IDs. Use the
    negotiated `HpkeHeaderLabels` when opening the CEK.

### Security Note: Multi-Recipient HNDL Protection

When encrypting a `COSE_Encrypt` message to multiple recipients to defend
against Harvest-Now-Decrypt-Later (HNDL) adversaries, **every** recipient
sharing the same Content Encryption Key (CEK) must use a quantum-resistant
(pure PQ or PQ/T hybrid) key-management algorithm. Mixing a classical RSA/ECDH
recipient alongside a PQ-HPKE recipient allows a future quantum adversary to
recover the shared CEK via the classical recipient.

---

## 6. `sd-cwt` Companion Crate Support

`sd-cwt 1.0.0` (implementing `draft-ietf-spice-sd-cwt-08`) is ready for
post-quantum issuers:

- `SdCwtValidator` accepts `AlgorithmML_DSA_44 (-48)`,
  `AlgorithmML_DSA_65 (-49)`, and `AlgorithmML_DSA_87 (-50)` as fully specified
  signature algorithms alongside `Ed25519` and `ESP*`.
- `HEADER_KCWT`, `HEADER_CWT_CLAIMS`, and `HEADER_TYP` take their values from the
  `cose2::iana` constants.
- Applications can use `Key::thumbprint_sha256()`, or supply SHA-256 to
  `Key::thumbprint_with()`, for a 32-byte `kid` or CWT confirmation (`cnf.ckt`)
  identifier. Resolving the key and verifying the holder's proof remain
  application responsibilities. [SD-CWT protocol boundaries](../sd-cwt/README.md#protocol-boundaries)

---

## 7. Operational Considerations & Verification

### 7.1 Size Comparison & Resource Limits

Post-quantum keys and signatures are substantially larger than elliptic-curve
equivalents:

| Algorithm | Public Key | Signature | Signature and public-key size relative to Ed25519 |
| --- | --- | --- | --- |
| `Ed25519` (classical baseline) | 32 B | 64 B | 1× |
| `ML-DSA-44` | 1,312 B | 2,420 B | ~38× signature, 41× public key |
| `ML-DSA-65` | 1,952 B | 3,309 B | ~52× signature, 61× public key |
| `ML-DSA-87` | 2,592 B | 4,627 B | ~72× signature, 81× public key |
| `SLH-DSA-*-128s` *(future)* | 32 B | 7,856 B | ~123× signature, 1× public key |
| `FN-DSA-512` *(future)* | 897 B | 666 B | ~10× signature, 28× public key |

`cose2::CborLimits` bounds nesting depth and item count and can require
definite-length CBOR. Enforce a transport byte limit separately for ordinary
COSE. The SD-CWT high-level APIs also apply `ProcessingLimits::max_input_bytes`,
which defaults to 8 MiB. When sizing a transport or decoder, account for the
actual encoded message, including the signature and any keys carried in headers.

### 7.2 Test Vector & Cross-Backend Verification

The test suite verifies PQC wire compliance against official specifications:

- **RFC 9964 Appendix A.2** (`tests/common/rfc9964_vectors.rs`,
  `tests/pqc_extensions.rs`, `tests/crypto_ml_dsa.rs`): decodes all three
  official ML-DSA-44, ML-DSA-65, and ML-DSA-87 `COSE_Key` and `COSE_Sign1`
  vectors, verifies exact `ToBeSigned` (`Sig_structure`) bytes, verifies
  `Key::thumbprint_sha256()` matches every official `kid`, and verifies all
  three signatures under both `crypto-ml-dsa` and `crypto-aws-lc-rs`.
- **RFC 9679 §6** (`tests/pqc_extensions.rs`): verifies exact canonical CBOR
  thumbprint input and SHA-256 digest for the official EC2 example.
- **`draft-ietf-cose-hpke-27` §5.1 & §5.2** (`tests/pqc_extensions.rs`): decodes
  the official `COSE_Encrypt0` and `COSE_Encrypt` + `COSE_Recipient` wire
  examples and verifies exact `Enc_structure` (`aad`) and deterministic
  `Recipient_structure` (`info`) construction.
- **Cross-backend interoperability** (`tests/pqc_extensions.rs`): verifies
  identical public-key derivation and mutual sign/verify interop between
  `crypto-aws-lc-rs` and `crypto-ml-dsa` (both hedged and deterministic modes).

---

## 8. Roadmap

Future releases will add IANA constants and optional backends as IETF drafts
reach final RFC / IANA assignment:

1. **Finalized COSE-HPKE & SLH-DSA (next minor release)**
   - Add official `ek`, `psk_id`, and `HPKE-*` / `HPKE-*-KE` constants to
     `cose2::iana` and wire `HPKE-*-KE` IDs into `classify_recipient_algorithm`.
   - Add finalized `SLH-DSA` algorithm constants to `cose2::iana` and
     `sd-cwt`, plus an optional pure-Rust `crypto-slh-dsa` backend using
     RustCrypto's [`slh-dsa` crate](https://docs.rs/crate/slh-dsa).
2. **PQ/T Hybrid Encryption & Composite Signatures**
   - Add finalized `draft-ietf-cose-hpke-pq-pqt` suites (`MLKEM768-X25519`,
     `MLKEM768-P256`, `MLKEM1024-P384`, `ML-KEM-512/768/1024`) and an
     optional pure-Rust `crypto-hpke` backend implementing `HpkeSealer` /
     `HpkeOpener`, along with optional multi-recipient HNDL downgrade guards.
   - Add an optional composite signer/verifier once the COSE identifiers and
     encodings in `draft-ietf-jose-pq-composite-sigs` are finalized. RFC 10073
     supplies the underlying X.509 composite signature specification.
3. **Long-Term Tracking**
   - `FN-DSA` (`draft-ietf-cose-falcon`) once NIST FIPS 206 and IANA
     assignments are finalized.
   - Native `PQ-KEM` (`draft-ietf-cose-pqc-kem`) if adoption warrants an
     alternative to COSE-HPKE.

[iana-cose]: https://www.iana.org/assignments/cose/cose.xhtml
[rfc9679]: https://www.rfc-editor.org/rfc/rfc9679
[rfc9864]: https://www.rfc-editor.org/rfc/rfc9864
[rfc9964]: https://www.rfc-editor.org/rfc/rfc9964
[rfc9995]: https://www.rfc-editor.org/rfc/rfc9995
[rfc10073]: https://www.rfc-editor.org/rfc/rfc10073
[cose-hpke]: https://datatracker.ietf.org/doc/html/draft-ietf-cose-hpke-27
[cose-hpke-pq]: https://datatracker.ietf.org/doc/draft-ietf-cose-hpke-pq-pqt/
[cose-slh-dsa]: https://datatracker.ietf.org/doc/draft-ietf-cose-sphincs-plus/
[composite-sigs]: https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/
[cose-falcon]: https://datatracker.ietf.org/doc/draft-ietf-cose-falcon/
[cose-pqc-kem]: https://datatracker.ietf.org/doc/draft-ietf-cose-pqc-kem/
[ckt]: https://www.rfc-editor.org/rfc/rfc9679.html#section-5.6
[getrandom]: https://docs.rs/getrandom/0.4.3/getrandom/#webassembly-support
