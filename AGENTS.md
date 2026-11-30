# AGENTS.md

This guide is for contributors to this workspace. For application code, start
with the [consumer API guide](docs/agent-guide.md). For ML-DSA providers, AKP
keys, Hash Envelopes and COSE-HPKE, consult the [post-quantum guide](docs/post-quantum.md).

## Workspace

- `cose2` implements [COSE][cose] and [CWT][cwt] on [`cbor2`][cbor2]. The
  default dependency graph is crypto-free. Callers provide cryptography
  through traits or opt into a backend.
- `sd-cwt` implements `draft-ietf-spice-sd-cwt-08` on `cose2` and uses SHA-256
  for disclosure hashing. Its protocol boundaries are in the [SD-CWT guide](sd-cwt/README.md).
- Both crates use Rust 2021 with MSRV **1.89**. Keep repository code in safe Rust.

## Setup and verification

Cargo builds both crates directly. At the root, use `--workspace` to include
`sd-cwt`. The release scripts and their tests require Python 3.11+ for
`tomllib`. Run the same baseline checks as [CI](.github/workflows/ci.yml).

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets --all-features
cargo test --workspace --doc --all-features
RUSTDOCFLAGS='-D warnings' cargo doc --workspace --all-features --no-deps
python3 -m unittest discover -s scripts -p 'test_*.py'
```

Runnable smoke tests cover custom crypto, ring, pure-Rust ML-DSA and SD-CWT.

```sh
cargo run --example custom_crypto_traits
cargo run --example sign1_ring --features crypto-ring
cargo run --example sign1_ml_dsa --features crypto-ml-dsa
cargo run -p sd-cwt --example basic
```

Keep the separate `--doc` run because `--all-targets` skips doctests. For
provider or feature-gate changes, lint and test the affected backend on its
own. The all-features build selects ring for classical algorithms, so the
aws-lc-rs classical paths need an isolated build.

```sh
cargo clippy -p cose2 --no-default-features --features crypto-aws-lc-rs --all-targets -- -D warnings
cargo test -p cose2 --no-default-features --features crypto-aws-lc-rs --all-targets
```

Substitute `crypto-ring`, `crypto-ml-dsa`, `crypto-ed25519-dalek` or
`crypto-aes-gcm` for other isolated builds. Run the following checks when the
affected area warrants them.

```sh
cargo +1.89 test --workspace --all-targets --all-features
cargo build -p cose2 --no-default-features
cargo tree -p cose2 --no-default-features -e normal
cargo check --manifest-path fuzz/Cargo.toml --locked
cargo llvm-cov --workspace --all-targets --all-features --fail-under-lines 85
```

The default `cose2` dependency tree must not contain `ring`, `aws-lc-rs`,
`ed25519-dalek`, `aes-gcm`, or `ml-dsa`. CI also checks package contents,
RustSec advisories and the IANA registries. Report which checks ran and
distinguish fuzz-target compilation from a fuzzing run.

## Feature flags

| Feature | Implementation |
| --- | --- |
| `default = []` | Wire formats, validation and pluggable traits. |
| `crypto-ring` or `crypto` | `RingSigner`, `RingVerifier`, `RingMacer` and `RingEncryptor` in `src/crypto.rs`. |
| `crypto-aws-lc-rs` | The shared providers plus ML-DSA on `RingSigner` and `RingVerifier`. With both backends enabled, ring handles classical algorithms and aws-lc-rs still handles ML-DSA. |
| `crypto-ml-dsa` | Pure-Rust `MlDsaSigner` and `MlDsaVerifier` in `src/ml_dsa.rs`. Hedged signing is the default, with explicit deterministic APIs. |
| `crypto-ed25519-dalek` | `Ed25519Signer` and `Ed25519Verifier` in `src/ed25519.rs`. |
| `crypto-aes-gcm` | `AesGcmEncryptor` in `src/aes_gcm.rs`. |

## Repository layout

| Area | Paths |
| --- | --- |
| Public API and registered labels | `src/lib.rs`, `src/traits.rs`, `src/iana.rs` |
| Headers, keys and shared CBOR maps | `src/header.rs`, `src/key.rs`, `src/label.rs`, `src/map.rs` |
| Signing, MAC and Hash Envelope | `src/sign1.rs`, `src/sign.rs`, `src/mac0.rs`, `src/mac.rs`, `src/hash_envelope.rs` |
| Encryption, recipients, HPKE and KDF context | `src/encrypt0.rs`, `src/encrypt.rs`, `src/recipient.rs`, `src/hpke.rs`, `src/context.rs` |
| CWT claims and validation | `src/cwt.rs` |
| Strict decoding, tags, legacy countersignatures and message helpers | `src/strict.rs`, `src/tag.rs`, `src/countersign.rs`, `src/util.rs`, `src/error.rs` |
| Protocol and mutable-state regressions | `tests/hardening.rs`, `tests/validation_state.rs`, `tests/rfc_examples.rs` |
| PQC vectors and provider tests | `tests/pqc_extensions.rs`, `tests/common/rfc9964_vectors.rs`, `tests/crypto_*.rs` |
| Fuzz targets in a separate workspace | `fuzz/fuzz_targets/` |
| IANA checks and release tooling | `scripts/check_iana_algorithms.py`, `scripts/publish_crates.py`, `scripts/test_*.py` |
| Runnable examples, consumer guides and migration notes | `examples/`, `docs/` |

`sd-cwt` keeps its public API at the crate root and its processing modules
private. Preserve the root re-exports when moving code.

| Path                                               | Contents                                                                                    |
| -------------------------------------------------- | ------------------------------------------------------------------------------------------- |
| `sd-cwt/src/lib.rs`                                | Public exports, constants, header helpers, encrypted-disclosure metadata and shared limits. |
| `sd-cwt/src/disclosure.rs`                         | Disclosure encoding/decoding, hashing and plaintext disclosure headers.                     |
| `sd-cwt/src/issuance.rs`                           | Salt provider and pre-issuance redaction/decoy conversion.                                  |
| `sd-cwt/src/restore.rs`                            | Disclosure matching, bounded restoration and pruning.                                       |
| `sd-cwt/src/validation.rs`                         | Envelope/claim validation and combined signature-verification API.                          |
| `sd-cwt/src/tests.rs`, `sd-cwt/tests/hardening.rs` | Unit tests and protocol regressions.                                                        |

## Invariants to preserve

1. **No `unsafe`.** The crate is `#![forbid(unsafe_code)]`.
2. **The default `cose2` build stays crypto-free.** Crypto dependencies belong
   behind the backend feature flags. The companion `sd-cwt` crate's SHA-256
   dependency is intentional.
3. **Reuse decoded protected-header bytes verbatim.** The raw protected header
   captured on decode is fed back into `Sig_structure` / `MAC_structure` /
   `Enc_structure` and the HPKE `Recipient_structure`. Preserve the original
   protected byte string even when the decoded map has a nonpreferred encoding.
4. **Newly built protected headers and keys serialize canonically** (RFC 8949
   §4.2.1). `CoseMap::to_vec` must match `cbor2::to_canonical_vec` byte for byte.
5. **Applications supply their keys.** Symmetric encryption
   takes a full `IV`, or a `Partial IV` combined with `Encryptor::base_iv`.
   HPKE derives its nonce internally and rejects both IV headers. Signing
   backends own any randomness required by the selected signing mode.
6. **`external_aad: None` authenticates an empty byte string.** Use the same
   AAD when creating and verifying or decrypting the message.
7. **Detached payload / detached ciphertext are explicit APIs** (`*_detached*`).
   Do not hand-encode `nil` and call the embedded helpers.
8. **Keep tests green and coverage high.** CI enforces the line threshold in
   `.github/workflows/ci.yml`; new protocol paths need positive and negative
   tests in `tests/` or inline.
9. **`clippy -D warnings`, `rustdoc -D warnings`, and `rustfmt` must all pass.**
10. **Recheck mutable header buckets at crypto entry points.** Public headers
    can change after decoding. Verification/decryption must reject bucket
    collisions, misplaced `crit` and conflicting IV parameters, just as encoding
    does. Unknown critical headers require explicit provider support; built-in
    providers must enforce imported `key_ops` restrictions.
11. **Keep CWT wrappers outside claims.** `Claims::to_vec` encodes an untagged
    map; `message.to_cwt_vec()` emits `61(COSE_Tagged(...))`. The old
    `61(claims-map)` form has explicit legacy helpers.

## Post-quantum protocol rules

- **AKP keys.** Interpret labels `-1` and `-2` only after checking `kty = 7`.
  For ML-DSA-44/65/87, validate public-key lengths of 1,312/1,952/2,592 bytes
  and a 32-byte seed when `priv` is present, including in the default build.
  Signing-key providers also check that `pub` matches the key derived from
  `priv`. An AKP thumbprint covers `kty`, `alg` and `pub`.
- **Hash Envelopes.** Require a recognized hash algorithm at protected label
  258. Labels 259 and 260 are optional and protected. Reject `content type`
  (3) in either bucket. Replacing metadata clears omitted optional parameters
  and fails if doing so would remove a critical parameter.
- **COSE-HPKE.** Follow draft-27 and keep tentative IANA values in fixtures or
  caller configuration. `ek` is unprotected. A declared `alg` is protected and
  can be omitted for an out-of-band suite. PSK mode requires a nonempty
  protected `psk_id`. Base mode omits it. Check `kid` when both sides supply one.
  Bind the protected recipient bytes and next-layer algorithm into HPKE `info`
  for key encryption. Two-step operations must retain the prepared labels and
  key ID, and reject incomplete Seal output before encoding.
- **Verification.** Exercise the RFC 9964 Appendix A.2 vectors and both ML-DSA
  backends for key import or signature changes. HPKE tests cover draft wire
  examples, two-step operations and message round trips with a test provider.

## SD-CWT rules

- Work against the draft revision declared by the crate, currently draft-08.
  Keep protocol changes consistent with its README, examples and regressions.
- Registered claims that must never be redacted are checked at the payload and
  protected `CWT_Claims` roots. The same numeric keys in application maps nested
  inside claims do not acquire registered-claim semantics.
- Compare duplicate structured claims after restoring available disclosures.
  Keep unmatched markers until comparison finishes, then prune them for Verifier
  mode. Different salts/hashes are not proof of different original values;
  reject visible conflicts. Holder mode requires every redaction to be matched.
- Apply definite-length CBOR checks to embedded protected-header bytes and
  encoded payloads/disclosures as well as the outer COSE message. Ordinary COSE
  still accepts valid nonpreferred and indefinite-length encodings.
- Issuance and restoration must agree on allowed keys, including the 1–255
  **octet** text-key limit. Preserve disclosure bytes exactly for hashing, require
  unique salts, and enforce `ProcessingLimits` across traversal/restoration.
- Restore-only helpers do not verify issuer signatures. The combined
  `verify_validate_and_restore_sd_cwt` API verifies the issuer and checks draft
  structure. KBT/holder binding, trust, current-time/identity policy and concrete
  encrypted-disclosure cryptography remain application responsibilities.

## Performance and code structure

- Keep private message Wire decoders behind `tag::message_body`'s strict shape
  validation, which also rejects duplicate map keys at every depth. Their
  direct `serde_bytes` decoding avoids an intermediate copy, and their header
  maps use `header::deserialize_checked` instead of a second strict pass;
  independently deserializable types still need strict byte-string handling.
- `CoseMap::to_vec` writes deterministic CBOR without copying the map into a
  dynamic `Value`. Its output must stay byte-identical to
  `cbor2::to_canonical_vec`; extend
  `tests/hardening.rs::map_encoding_matches_cbor2_deterministic_encoding` when
  changing it.
- Message modules share `util::prepare_headers`, `util::sync_protected_raw`
  and `header::validate_layer` for the prepare, attach-result and recheck
  steps. One-step operations store their result directly after `prepare_*`
  instead of repeating the validation in `set_*`.
- Protected-state checks compare canonical bytes first and retain a semantic
  fallback for decoded nonpreferred encodings. Never replace authenticated raw
  bytes as part of this optimization.
- Prefer borrowed serialization and appropriately sized buffers for large
  payloads/ciphertexts. Reuse existing header/algorithm helpers; keep small,
  explicit protocol modules instead of introducing a generic message framework.
- Measure encoding, decoding and restoration separately with the supplied
  probes. Report measured scope rather than extrapolating a helper's speedup to
  the entire library:

```sh
cargo run --release --example benchmark_encoding
cargo run --release -p sd-cwt --example benchmark_restore
```

## Adding a backend algorithm

Use the algorithm mappings in `src/crypto.rs` for HMAC, AEAD, ECDSA, RSA
and aws-lc-rs ML-DSA. Return an explicit error for an unsupported algorithm.
Update the [provider recipes](docs/agent-guide.md#crypto-ring-algorithm-recipes)
and add a round-trip test to the affected `tests/crypto_*.rs` suite. Run the
isolated aws-lc-rs checks as well as the all-features suite for changes to
the shared provider. Keep ML-DSA gated by `crypto-aws-lc-rs` even when
`crypto-ring` is also enabled.

Ed25519 private-key import requires both `d` and matching `x` for ring and
aws-lc-rs. The standalone dalek importer can derive an omitted `x`.

## Packaging and releases

- `.github/workflows/release.yml` runs on pushed `v*` tags, uses the `release`
  GitHub environment and authenticates to crates.io through Trusted Publishing.
  Its environment must match the crates.io publisher configuration.
- `scripts/publish_crates.py` reads package versions from both manifests and
  publishes `cose2` before `sd-cwt`. It skips existing versions and rechecks the
  registry between retries, allowing recovery from partial publication.
- `python3 scripts/publish_crates.py --dry-run` reads registry state without
  uploading. Running it without `--dry-run` publishes packages. Script tests
  mock both the registry and Cargo and perform no uploads.
- On stable Cargo, `cargo package --workspace --locked` builds and verifies
  both archives. Its temporary registry supplies the packaged `cose2` version
  to `sd-cwt`, including before the release reaches crates.io.

[cose]: https://datatracker.ietf.org/doc/html/rfc9052
[cwt]: https://datatracker.ietf.org/doc/html/rfc8392
[cbor2]: https://crates.io/crates/cbor2
