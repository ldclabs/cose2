# cose2

[![crates.io](https://img.shields.io/crates/v/cose2.svg)](https://crates.io/crates/cose2)
[![docs.rs](https://docs.rs/cose2/badge.svg)](https://docs.rs/cose2)

`cose2` implements CBOR Object Signing and Encryption (COSE, RFC 9052) and
CBOR Web Tokens (CWT, RFC 8392) for Rust 1.89 and later. It builds the wire
structures and authenticated bytes with `cbor2`. The default build has **no
cryptographic dependencies**. Supply a `Signer`, `Verifier`, `Macer` or
`Encryptor`, or enable a built-in provider. [COSE][cose] · [CWT][cwt] · [`cbor2`][cbor2]

The workspace includes `sd-cwt` for issuing, verifying and restoring
selective-disclosure CWTs under draft-08. [SD-CWT guide](sd-cwt/README.md)

## Quick start

Sign a `COSE_Sign1` message and verify it with the public key. This example
uses the standalone Ed25519 provider.

```sh
cargo add cose2 --features crypto-ed25519-dalek
```

```rust
use cose2::{
    ed25519::{Ed25519Signer, Ed25519Verifier},
    Error, Sign1Message,
};

fn main() -> Result<(), Error> {
    let seed = [7u8; 32]; // Example key. Load your own private seed in an application.
    let signer = Ed25519Signer::from_secret_key(&seed, None)?;
    let public_key = signer.to_cose_key()?;

    let mut message = Sign1Message::new(Some(b"release manifest".to_vec()));
    let wire = message.sign_and_encode(&signer, None)?;

    let verifier = Ed25519Verifier::from_cose_key(&public_key)?;
    let verified = Sign1Message::verify_and_decode(&verifier, &wire, None)?;
    assert_eq!(
        verified.payload.as_deref(),
        Some(b"release manifest".as_slice())
    );
    Ok(())
}
```

The second argument to `sign_and_encode` is external authenticated data (AAD).
`None` authenticates an empty byte string. If you supply AAD, pass the same
bytes to `verify_and_decode`.

## Features

| Cargo feature | Provider and supported operations |
| --- | --- |
| Default (`[]`) | COSE/CWT encoding, key and header validation, thumbprint inputs, Hash Envelopes and HPKE protocol helpers. Applications supply the cryptographic operations. |
| `crypto-ring` or `crypto` | `crypto::{RingSigner, RingVerifier, RingMacer, RingEncryptor}` for Ed25519, ECDSA, RSA, HMAC, AES-GCM and ChaCha20/Poly1305. |
| `crypto-aws-lc-rs` | The same provider types backed by AWS-LC, plus ML-DSA-44/65/87 signing and verification. |
| `crypto-ml-dsa` | Pure-Rust `ml_dsa::{MlDsaSigner, MlDsaVerifier}` for all three ML-DSA parameter sets. Signing defaults to hedged mode and also supports deterministic signatures. |
| `crypto-ed25519-dalek` | Standalone `ed25519::{Ed25519Signer, Ed25519Verifier}`. |
| `crypto-aes-gcm` | Standalone `aes_gcm::AesGcmEncryptor` for A128GCM and A256GCM. |

When both shared backends are enabled, ring handles classical algorithms and
AWS-LC handles ML-DSA. The `Backend*` aliases let applications use either
backend with the same imports. [Algorithm and key-parameter recipes][agent-recipes]

For ML-DSA examples, AKP key formats, key thumbprints, Hash Envelopes and the
COSE-HPKE draft implemented by this release, see the [post-quantum guide][pqc].

## Use the API by task

| Task | Entry point | What the caller supplies |
| --- | --- | --- |
| Sign or MAC an embedded payload | `Sign1Message::sign_and_encode` or `Mac0Message::compute_and_encode` | A signer or MAC provider. Both message types offer `verify_and_decode`. |
| Sign or MAC a detached payload | `sign_detached_and_encode` or `compute_detached_and_encode` | Transport the payload separately and pass it to `verify_detached_and_decode`. |
| Use multiple signers or MAC recipients | `SignMessage` or `MacMessage` | One `Signature` per signer or a list of `Recipient` entries for the MAC. |
| Encrypt with a symmetric key | `Encrypt0Message` or `EncryptMessage` | An `Encryptor` and a full IV, or a Partial IV and base IV. `EncryptMessage` also takes recipients. |
| Encrypt with HPKE | `Encrypt0Message::hpke_encrypt_and_encode` or `Recipient::hpke_encrypt_cek` | A provider implementing `HpkeSealer`/`HpkeOpener` and the agreed `ek`/`psk_id` labels. |
| Use an HSM or async service | The matching `prepare_*` and `set_*` methods | Run the remote operation on the prepared bytes and attach the result to the same message. |
| Sign or MAC a preimage digest | `HashEnvelope::apply_to_protected` and `message.hash_envelope()` | Compute the digest and compare it with the authenticated payload during preimage verification. |
| Work with COSE keys | `Key`, `KeySet`, `Key::thumbprint_with` | Choose a hash function, or use `thumbprint_sha256` with ring or AWS-LC. `KeySet::lookup(kid)` returns all matches. |
| Issue or consume a CWT | `cwt::Claims`, `cwt::Validator`, `message.to_cwt_vec()` | Encode the untagged claims map as the payload. The CWT tag wraps the tagged COSE message. |
| Verify and restore disclosed claims | `sd_cwt::verify_validate_and_restore_sd_cwt` | Supply the issuer verifier, restoration mode and validation options. The application handles trust, time policy and holder binding. |

## Design notes

- **Authenticated headers.** Decoding preserves the original protected-header
  bytes for verification and decryption, including nonpreferred CBOR encodings.
  Newly built protected headers and keys use deterministic CBOR. Message APIs
  recheck mutable headers, including bucket collisions and critical parameters.
- **Keys and extensions.** Headers, keys and claims use integer or text labels.
  `Header` and `Key` expose their underlying `CoseMap` for custom parameters.
  A COSE key requires `kty`. Built-in providers enforce `key_ops`.
  `KeySet::from_slice` skips malformed
  members, and `from_slice_strict` rejects the whole set on an invalid member.
- **Encryption.** `Some(Vec::new())` represents empty plaintext. Symmetric
  encryption takes a caller-supplied nonce. HPKE derives its nonce internally.
  Use the explicit detached-ciphertext APIs when transporting ciphertext out of band.
  `Recipient` also models direct, key-wrap, key-transport and key-agreement
  structures. Applications supply the corresponding key-management operations.
- **Protocol decoding.** Decoders check wire types and duplicate map keys.
  `Sign1Message::from_slice_with_limits` accepts CBOR depth, item-count and
  definite-length settings. CWT decoding requires the outer CWT tag to wrap a
  tagged COSE message. `Claims::from_slice_legacy_tagged` reads the legacy
  tagged claims map.
- **Additional structures.** `KdfContext`, `PartyInfo` and `SuppPubInfo` model
  the RFC 9053 key-derivation context. `Header` supports legacy RFC 8152 full
  countersignatures.

## Runnable examples

Run these from a repository checkout.

```sh
cargo run --example custom_crypto_traits
cargo run --example detached_payload
cargo run --example cwt_sign1
cargo run --example sign1_ring --features crypto-ring
cargo run --example sign1_ml_dsa --features crypto-ml-dsa
cargo run --example mac0_ring --features crypto-ring
cargo run --example encrypt0_ring --features crypto-ring
cargo run -p sd-cwt --example basic
```

The [API guide][agent-guide] includes provider recipes and two-step examples.
For the CWT wrapper and typed-claims changes introduced in 0.5, see the
[0.4 to 0.5 migration guide](docs/migration-0.5.md).

## Testing

Run the workspace tests, including the RFC vectors, with both commands.

```sh
cargo test --workspace --all-targets --all-features
cargo test --workspace --doc --all-features
```

For the backend-specific checks, MSRV and coverage commands, see the
[repository guide](AGENTS.md). To measure encoding and SD-CWT restoration,
run the corresponding probe.

```sh
cargo run --release --example benchmark_encoding
cargo run --release -p sd-cwt --example benchmark_restore
```

Related implementations are available in [TypeScript](https://github.com/ldclabs/cose-ts)
and [Go](https://github.com/ldclabs/cose).

## License

Licensed under the [MIT License](LICENSE).

[cose]: https://datatracker.ietf.org/doc/html/rfc9052
[cwt]: https://datatracker.ietf.org/doc/html/rfc8392
[cbor2]: https://crates.io/crates/cbor2
[agent-guide]: docs/agent-guide.md
[agent-recipes]: docs/agent-guide.md#crypto-ring-algorithm-recipes
[pqc]: docs/post-quantum.md
