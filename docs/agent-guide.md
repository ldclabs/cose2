# Agent guide for cose2

This guide is for AI coding agents and code-generation tools that need to use
`cose2` without rediscovering the COSE and CWT protocol shape from scratch.

> Modifying this crate's own source? See [AGENTS.md](../AGENTS.md) for repository
> conventions, build/test/lint commands, and invariants to preserve.

## First decision

| Task | Use this API | Notes |
| --- | --- | --- |
| Sign one embedded payload | `Sign1Message::sign_and_encode` and `Sign1Message::verify_and_decode` | Most common COSE signature shape. |
| Sign one detached payload | `Sign1Message::sign_detached_and_encode` and `Sign1Message::verify_detached_and_decode` | The wire payload is `nil`; transport the payload separately. |
| Sign with multiple signers | `SignMessage` | Each signer gets its own `Signature`. |
| MAC one payload | `Mac0Message::compute_and_encode` and `Mac0Message::verify_and_decode` | Use for symmetric authentication without recipients. |
| MAC with recipients | `MacMessage` | Recipient-layer key distribution remains application-owned. |
| Encrypt one payload | `Encrypt0Message::encrypt_and_encode` and `Encrypt0Message::decrypt_and_decode` | Requires `IV`, or `Partial IV` plus `Encryptor::base_iv`. |
| Encrypt with recipients | `EncryptMessage` | `cose2` models recipients but does not perform CEK wrapping/agreement. |
| Async or remote signing | `prepare_signature` / `prepare_signatures`, then `set_signature` / `set_signatures` | Sign the returned `Sig_structure` bytes with KMS/HSM/async code. |
| Async or remote MAC | `prepare_tag` / `prepare_detached_tag`, then `set_tag` | MAC the returned `MAC_structure` bytes with HSM/KMS/async code. |
| Async or remote encryption | `prepare_encryption`, then `set_ciphertext` | Encrypt with the returned nonce and `Enc_structure` AAD. |
| Encode or validate CWT claims | `cwt::Claims`, `cwt::ClaimsMap`, `cwt::Validator` | `Claims::to_vec` emits the untagged payload map; call `message.to_cwt_vec()` after protecting it. |
| Decode untrusted Sign1 input with custom limits | `Sign1Message::from_slice_with_limits` with `CborLimits` | Set `require_definite` for profiles such as SD-CWT that forbid indefinite-length items. |
| Store COSE keys | `Key` and `KeySet` | Default decode ignores malformed members per RFC 9052; use `from_slice_strict` for all-or-nothing input. `AKP` (`kty = 7`) requires `alg` and `pub`. |
| Compute a COSE Key Thumbprint | `Key::thumbprint_input`, `Key::thumbprint_with`, or `Key::thumbprint_sha256` | Implements RFC 9679 (`OKP`, uncompressed `EC2`, `RSA`, `Symmetric`, `HSS-LMS`) and RFC 9964 §6 (`AKP`). |
| Sign or MAC a preimage digest (Hash Envelope) | `HashEnvelope::apply_to_protected` and `message.hash_envelope()` | RFC 9995 protected `258`/`259`/`260` headers; forbids `content type (3)`. |
| Sign with post-quantum ML-DSA | `ml_dsa::MlDsaSigner` (`crypto-ml-dsa`) or `RingSigner::ml_dsa_from_seed` (`crypto-aws-lc-rs`) | RFC 9964 ML-DSA-44/65/87 (`-48`/`-49`/`-50`) using 32-byte FIPS 204 seed in `AKP` `priv`. Pure-Rust signer defaults to hedged with `with_deterministic(true)` / `sign_deterministic`. |
| Encrypt with COSE-HPKE | `Encrypt0Message::hpke_*` (Integrated) or `Recipient::hpke_*` (Key Encryption) | Implement `HpkeSealer`/`HpkeOpener` or use two-step `prepare_hpke_*`/`set_hpke_*`; pass `HpkeHeaderLabels` for `ek`/`psk_id`. |
| Verify a legacy countersignature | `Header::counter_signatures`, then `CounterSignature::verify` | Pass the target structure's exact protected bytes and its third body field. Prefer RFC 9338 countersignature V2 in new protocols. |

## Feature selection

- Default features are empty. The default build has no cryptographic backend.
- Use the `Signer`, `Verifier`, `Macer`, and `Encryptor` traits when the
  application already owns cryptography.
- Enable `crypto-ring` or aggregate `crypto` to use `RingSigner`,
  `RingVerifier`, `RingMacer`, and `RingEncryptor`, or `crypto-aws-lc-rs` to
  back those same providers with `aws-lc-rs` instead of `ring`. When both
  backend features are enabled, `crypto-ring` takes precedence for classical
  algorithms, while `crypto-aws-lc-rs` additively enables ML-DSA-44/65/87 on
  `RingSigner`/`RingVerifier`.
- New code that may switch between those features can use the neutral
  `BackendSigner`, `BackendVerifier`, `BackendMacer`, and `BackendEncryptor`
  aliases.
- Standalone `crypto-ml-dsa` (pure-Rust ML-DSA-44/65/87 with hedged default and
  deterministic option), `crypto-ed25519-dalek`, and `crypto-aes-gcm` providers
  are also available without `ring`/`aws-lc-rs`. The dalek Ed25519 importer can
  derive an omitted public `x` from the private seed; ring/aws-lc-rs import
  requires both `d` and matching `x`. ML-DSA `from_cose_key` requires both 32-byte
  `priv` seed and matching `pub` (RFC 9964 §7.4).
- Do not add an always-on crypto dependency to this crate. Optional crypto
  providers belong behind feature flags.

## Crypto-ring algorithm recipes

These tables describe the built-in `crypto-ring` providers. They are the source
of the two mistakes agents make most often: choosing the wrong `iana` algorithm
constant, and omitting a required COSE key parameter. All constants live in the
[`iana`](https://docs.rs/cose2/latest/cose2/iana/index.html) module and are
plain `i64` values.

`from_cose_key` requires the key's `alg` to be a registered **integer**
algorithm; private text-string algorithms are rejected by the built-in backend.
If `key_ops` is present, providers enforce it for every operation. SD-CWT
profiles should use the fully specified `Ed25519` or `ESP*` identifiers.

### Signatures — `RingSigner` / `RingVerifier`

| Algorithm | `iana` algorithm constant | `kty` | `crv` | Signer key params (private) | Verifier key params (public) |
| --- | --- | --- | --- | --- | --- |
| Ed25519 / legacy EdDSA | `AlgorithmEd25519` / `AlgorithmEdDSA` | `KeyTypeOKP` | `EllipticCurveEd25519` | `d`, matching `x` (both required by ring/aws-lc-rs) | `x` |
| ESP256 / ES256 | `AlgorithmESP256` / `AlgorithmES256` | `KeyTypeEC2` | `EllipticCurveP_256` | `d`, `x`, `y` | `x`, `y` |
| ESP384 / ES384 | `AlgorithmESP384` / `AlgorithmES384` | `KeyTypeEC2` | `EllipticCurveP_384` | `d`, `x`, `y` | `x`, `y` |
| RS256 / RS384 / RS512 | `AlgorithmRS256` / `AlgorithmRS384` / `AlgorithmRS512` | `KeyTypeRSA` | — | `n`, `e`, `d`, `p`, `q`, `dP`, `dQ`, `qInv` | `n`, `e` |
| PS256 / PS384 / PS512 | `AlgorithmPS256` / `AlgorithmPS384` / `AlgorithmPS512` | `KeyTypeRSA` | — | `n`, `e`, `d`, `p`, `q`, `dP`, `dQ`, `qInv` | `n`, `e` |
| ML-DSA-44 / 65 / 87 (`crypto-aws-lc-rs` or `crypto-ml-dsa`) | `AlgorithmML_DSA_44` / `AlgorithmML_DSA_65` / `AlgorithmML_DSA_87` | `KeyTypeAKP` | — | `pub`, 32-byte `priv` seed (must match `pub`) | `pub` |

Key-parameter constants: `OKPKeyParameterD` / `OKPKeyParameterX`,
`EC2KeyParameterD` / `EC2KeyParameterX` / `EC2KeyParameterY`,
`RSAKeyParameterN` / `E` / `D` / `P` / `Q` / `DP` / `DQ` / `QInv`,
`AKPKeyParameterPub` / `AKPKeyParameterPriv`. ECDSA `x`/`y`
are the raw affine coordinates; the provider builds the uncompressed SEC1 point.

Non-key constructors also exist: `RingSigner::ed25519_from_pkcs8`,
`esp256_from_pkcs8`, `es256_from_pkcs8`, `esp384_from_pkcs8`,
`es384_from_pkcs8`, `rsa_from_pkcs8`, `rsa_from_der`, `ml_dsa_from_seed`,
`ml_dsa_from_pkcs8`; `RingVerifier::ed25519`, `ecdsa`, `rsa_components`,
`rsa_der`, `ml_dsa`; and `ml_dsa::MlDsaSigner::from_seed` /
`ml_dsa::MlDsaVerifier::from_public_key` under `crypto-ml-dsa`.

### MAC — `RingMacer` (`kty = KeyTypeSymmetric`, key param `k`)

| Algorithm | `iana` algorithm constant | Tag length |
| --- | --- | --- |
| HMAC 256/64 | `AlgorithmHMAC_256_64` | 8 bytes |
| HMAC 256/256 | `AlgorithmHMAC_256_256` | 32 bytes |
| HMAC 384/384 | `AlgorithmHMAC_384_384` | 48 bytes |
| HMAC 512/512 | `AlgorithmHMAC_512_512` | 64 bytes |

### AEAD content encryption — `RingEncryptor` (`kty = KeyTypeSymmetric`, key param `k`)

| Algorithm | `iana` algorithm constant | Key size | Nonce (IV) size |
| --- | --- | --- | --- |
| A128GCM | `AlgorithmA128GCM` | 16 bytes | 12 bytes |
| A256GCM | `AlgorithmA256GCM` | 32 bytes | 12 bytes |
| ChaCha20/Poly1305 | `AlgorithmChaCha20Poly1305` | 32 bytes | 12 bytes |

The symmetric key byte string is `SymmetricKeyParameterK`. For `Partial IV`
support, set the key's `Base IV` (`KeyParameterBaseIV`) or call
`RingEncryptor::with_base_iv`; otherwise supply a full 12-byte `IV`.

Constructors taking raw bytes: `RingMacer::new(alg, key, kid)`,
`RingEncryptor::new(alg, key, kid)`.

## Copy-paste starting points

Run these examples from the repository root:

```sh
cargo run --example custom_crypto_traits
cargo run --example detached_payload
cargo run --example cwt_sign1
cargo run --example sign1_ring --features crypto-ring
cargo run --example sign1_ml_dsa --features crypto-ml-dsa
cargo run --example mac0_ring --features crypto-ring
cargo run --example encrypt0_ring --features crypto-ring
```

Use `examples/custom_crypto_traits.rs` when integrating another crypto library.
Use the `*_ring.rs` examples when the built-in `ring` backend is acceptable.

## Async or remote cryptography

The [`Signer`](https://docs.rs/cose2/latest/cose2/trait.Signer.html),
[`Macer`](https://docs.rs/cose2/latest/cose2/trait.Macer.html), and
[`Encryptor`](https://docs.rs/cose2/latest/cose2/trait.Encryptor.html) traits
are synchronous. They work well for in-process providers, including providers
that internally block. If the operation crosses an async runtime, HSM, KMS, IPC,
device queue, or separate service, use the two-step message APIs instead:

- Sign: `prepare_signature` / `prepare_detached_signature` on `Sign1Message`,
  or `prepare_signatures` / `prepare_detached_signatures` on `SignMessage`.
  Sign the returned `Sig_structure` bytes, then call `set_signature` or
  `set_signatures`.
- MAC: `prepare_tag` / `prepare_detached_tag` on `Mac0Message` or `MacMessage`.
  MAC the returned `MAC_structure` bytes, then call `set_tag`.
- Encrypt: `prepare_encryption` on `Encrypt0Message` or `EncryptMessage`.
  Encrypt `payload` with the returned nonce and AAD, then call
  `set_ciphertext`. For async decryption, use `prepare_decryption` with
  `ciphertext` or the detached ciphertext.
- COSE-HPKE: `prepare_hpke_encryption` / `set_hpke_ciphertext` /
  `prepare_hpke_decryption` on `Encrypt0Message`, and
  `prepare_hpke_cek_encryption` / `set_hpke_encrypted_cek` /
  `prepare_hpke_cek_decryption` on `Recipient`. COSE-HPKE forbids `IV` and
  `Partial IV` headers and binds `next_layer_alg` via deterministic
  `HpkeRecipientStructure`. A recipient can omit `alg` when both parties
  configure the suite out of band. Supply the same header labels and recipient
  `kid` throughout an outstanding operation, and a non-empty `psk_id` for PSK mode.

Keep each outstanding request with its own message. Attaching an external
result checks the prepared payload and protected headers. Multi-signature
messages also check signer order, and encryption checks the IV or Partial IV.
If an input changes, prepare again and use the result of the new request.

Sign1 example:

```rust
use cose2::{iana, Sign1Message};

# async fn kms_sign(_data: Vec<u8>) -> Result<Vec<u8>, cose2::Error> {
#     Ok(vec![1, 2, 3])
# }
# async fn example() -> Result<Vec<u8>, cose2::Error> {
let mut msg = Sign1Message::new(Some(b"payload".to_vec()));

let to_sign = msg.prepare_signature(
    Some(iana::AlgorithmEdDSA.into()),
    Some(b"key-1"),
    None,
)?;
let signature = kms_sign(to_sign).await?;

msg.set_signature(signature)?;
let encoded = msg.to_vec()?;
# Ok(encoded)
# }
```

Encrypt0 example:

```rust
use cose2::{iana, Encrypt0Message};

# async fn kms_encrypt(
#     _nonce: Vec<u8>,
#     _plaintext: Vec<u8>,
#     _aad: Vec<u8>,
# ) -> Result<Vec<u8>, cose2::Error> {
#     Ok(vec![1, 2, 3])
# }
# async fn example() -> Result<Vec<u8>, cose2::Error> {
let mut msg = Encrypt0Message::new(Some(b"payload".to_vec()));
msg.unprotected.set_iv(vec![0u8; 12]);

let context = msg.prepare_encryption(
    Some(iana::AlgorithmA128GCM.into()),
    Some(b"key-1"),
    12,
    None,
    None,
)?;
let ciphertext = kms_encrypt(
    context.nonce,
    msg.payload.as_deref().unwrap().to_vec(),
    context.aad,
).await?;

msg.set_ciphertext(ciphertext, false)?;
let encoded = msg.to_vec()?;
# Ok(encoded)
# }
```

For detached payloads or detached ciphertext, use the matching `prepare_detached_*`
or `set_ciphertext(..., true)` flow and pass the same detached bytes to the
verify/decrypt APIs.

## Protocol rules agents should not guess

- `external_aad` must match on creation and verification/decryption. Passing
  `None` is equivalent to an empty byte string, not to "ignore AAD".
- Protected header parameters are authenticated. Unprotected `kid` is only a
  key hint and is not globally unique.
- Decoding validates malformed `crit` and protected/unprotected label
  collisions. Verification/decryption rejects unknown critical labels; custom
  providers declare processed labels through `understood_critical_headers`.
- Message APIs do not generate encryption nonces. Encryption needs a full `IV`
  or a `Partial IV` combined with the encryptor's Base IV. Never reuse an AEAD
  nonce with the same key.
- Recipient structures are validated for known algorithm classes, but key wrap,
  key transport, ECDH agreement, and recipient-layer cryptography are
  application code.
- Detached payloads and detached ciphertext are explicit APIs. Do not encode
  `None` manually and then call the embedded-payload helpers.
- Top-level COSE messages use their registered tags from `to_vec`; decoders
  also accept an untagged body. CWT Claims Sets are untagged payload maps.
  Use `message.to_cwt_vec()` for `61(COSE_Tagged(...))`.
- Header, key, and claim maps use `Label` keys and `cbor2::Value` values. Use
  typed accessors where they exist.

## Verification commands

Use these before proposing a generated change:

```sh
cargo test --workspace --all-targets --all-features
cargo test --workspace --doc --all-features
cargo clippy --workspace --all-targets --all-features -- -D warnings
RUSTDOCFLAGS='-D warnings' cargo doc --workspace --all-features --no-deps
```

For quick example-only checks:

```sh
cargo run --example custom_crypto_traits
cargo run --example detached_payload
cargo run --example cwt_sign1
cargo run --example sign1_ring --features crypto-ring
cargo run --example sign1_ml_dsa --features crypto-ml-dsa
cargo run --example mac0_ring --features crypto-ring
cargo run --example encrypt0_ring --features crypto-ring
```
