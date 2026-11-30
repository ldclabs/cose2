//! Sign and verify a COSE_Sign1 message using pure-Rust ML-DSA-65 (RFC 9964)
//! and RFC 9679 AKP key thumbprints.
//!
//! Run with:
//! ```sh
//! cargo run --example sign1_ml_dsa --features crypto-ml-dsa
//! ```

use cose2::{
    iana,
    ml_dsa::{MlDsaSigner, MlDsaVerifier},
    Sign1Message,
};

fn main() -> Result<(), cose2::Error> {
    // Use a cryptographically secure random 32-byte seed in production.
    let seed = [0x42u8; 32];

    // Default hedged signing (FIPS 204 Algorithm 2 with fresh OS randomness).
    let signer =
        MlDsaSigner::from_seed(iana::AlgorithmML_DSA_65, &seed, Some(b"pqc-key-1".to_vec()))?;
    let public_key = signer.to_cose_key()?;
    let thumbprint_input = public_key.thumbprint_input()?;

    let mut msg = Sign1Message::new(Some(b"Post-quantum COSE payload".to_vec()));
    let encoded = msg.sign_and_encode(&signer, Some(b"example-aad"))?;

    let verifier = MlDsaVerifier::from_cose_key(&public_key)?;
    let verified = Sign1Message::verify_and_decode(&verifier, &encoded, Some(b"example-aad"))?;
    assert_eq!(
        verified.payload.as_deref(),
        Some(&b"Post-quantum COSE payload"[..])
    );

    // Deterministic signing is also available when reproducible signatures are required.
    let det_signer = signer.with_deterministic(true);
    let mut det_msg_a = Sign1Message::new(Some(b"Reproducible".to_vec()));
    let mut det_msg_b = Sign1Message::new(Some(b"Reproducible".to_vec()));
    let sig_a = det_msg_a.sign_and_encode(&det_signer, None)?;
    let sig_b = det_msg_b.sign_and_encode(&det_signer, None)?;
    assert_eq!(sig_a, sig_b);
    Sign1Message::verify_and_decode(&verifier, &sig_a, None)?;

    println!(
        "ML-DSA-65 round trip succeeded: {} bytes signed, {} bytes thumbprint input",
        encoded.len(),
        thumbprint_input.len()
    );
    Ok(())
}
