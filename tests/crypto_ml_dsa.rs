// Coverage for the pure-Rust `crypto-ml-dsa` backend (RFC 9964 / FIPS 204).
#![cfg(feature = "crypto-ml-dsa")]

#[path = "common/rfc9964_vectors.rs"]
mod rfc9964_vectors;

use cose2::{
    iana,
    ml_dsa::{MlDsaSigner, MlDsaSigningMode, MlDsaVerifier, ML_DSA_SEED_LEN},
    HashEnvelope, Key, Sign1Message, SignMessage, Signature, Signer, Verifier,
};

fn hx(s: &str) -> Vec<u8> {
    hex::decode(s.split_whitespace().collect::<String>()).unwrap()
}

#[test]
fn ml_dsa_verifies_all_rfc9964_appendix_a2_vectors() {
    for vec in &rfc9964_vectors::RFC9964_COSE_VECTORS {
        let key = Key::from_slice(&hx(vec.key_hex)).unwrap();
        let verifier = MlDsaVerifier::from_cose_key(&key).unwrap();
        assert_eq!(verifier.algorithm(), vec.alg, "{}", vec.name);
        assert_eq!(
            verifier.public_key(),
            hx(vec.raw_public_key_hex),
            "{}",
            vec.name
        );

        // Verify the official RFC 9964 COSE_Sign1 bytes.
        let decoded = Sign1Message::verify_and_decode(&verifier, &hx(vec.sign1_hex), None).unwrap();
        assert_eq!(
            decoded.payload.as_deref(),
            Some(&b"hello post quantum signatures"[..]),
            "{}",
            vec.name
        );

        // Flipping a bit in the signature fails verification.
        let mut tampered = hx(vec.sign1_hex);
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(
            Sign1Message::verify_and_decode(&verifier, &tampered, None).is_err(),
            "{}",
            vec.name
        );

        // Building a signer from the RFC 9964 private AKP COSE_Key derives the exact public key.
        let signer = MlDsaSigner::from_cose_key(&key).unwrap();
        assert_eq!(signer.algorithm(), vec.alg, "{}", vec.name);
        assert_eq!(signer.public_key(), verifier.public_key(), "{}", vec.name);
    }
}

#[test]
fn ml_dsa_hedged_default_and_deterministic_signing_modes() {
    let seed = [0x17u8; ML_DSA_SEED_LEN];

    for (alg, expected_pub_len, expected_sig_len) in [
        (iana::AlgorithmML_DSA_44, 1312usize, 2420usize),
        (iana::AlgorithmML_DSA_65, 1952, 3309),
        (iana::AlgorithmML_DSA_87, 2592, 4627),
    ] {
        // Default mode is FIPS 204 hedged (randomized) signing.
        let hedged = MlDsaSigner::from_seed(alg, &seed, Some(b"k1".to_vec())).unwrap();
        assert_eq!(hedged.signing_mode(), MlDsaSigningMode::Hedged);
        assert_eq!(hedged.public_key().len(), expected_pub_len);
        assert_eq!(Signer::kid(&hedged), Some(&b"k1"[..]));

        let verifier = MlDsaVerifier::from_cose_key(&hedged.to_cose_key().unwrap()).unwrap();
        assert_eq!(Verifier::kid(&verifier), Some(&b"k1"[..]));

        let sig_h1 = hedged.sign(b"same message").unwrap();
        let sig_h2 = hedged.sign(b"same message").unwrap();
        assert_eq!(sig_h1.len(), expected_sig_len);
        assert_eq!(sig_h2.len(), expected_sig_len);
        // Hedged signatures use fresh OS randomness and differ.
        assert_ne!(sig_h1, sig_h2);
        verifier.verify(b"same message", &sig_h1).unwrap();
        verifier.verify(b"same message", &sig_h2).unwrap();

        // Direct deterministic signing API produces repeatable signatures.
        let sig_d1 = hedged.sign_deterministic(b"same message").unwrap();
        let sig_d2 = hedged.sign_deterministic(b"same message").unwrap();
        assert_eq!(sig_d1.len(), expected_sig_len);
        assert_eq!(sig_d1, sig_d2);
        verifier.verify(b"same message", &sig_d1).unwrap();

        // Switching signer mode via with_deterministic / with_signing_mode.
        let det = hedged.with_deterministic(true);
        assert_eq!(det.signing_mode(), MlDsaSigningMode::Deterministic);
        let sig_d3 = det.sign(b"same message").unwrap();
        assert_eq!(sig_d1, sig_d3);

        // COSE_Sign1 deterministic signing produces identical wire messages.
        let mut m1 = Sign1Message::new(Some(b"deterministic payload".to_vec()));
        let mut m2 = Sign1Message::new(Some(b"deterministic payload".to_vec()));
        let w1 = m1.sign_and_encode(&det, Some(b"aad")).unwrap();
        let w2 = m2.sign_and_encode(&det, Some(b"aad")).unwrap();
        assert_eq!(w1, w2);
        let decoded = Sign1Message::verify_and_decode(&verifier, &w1, Some(b"aad")).unwrap();
        assert_eq!(
            decoded.payload.as_deref(),
            Some(&b"deterministic payload"[..])
        );

        // Toggling back to hedged works via both helpers.
        let back_hedged = det.with_signing_mode(MlDsaSigningMode::Hedged);
        assert_eq!(back_hedged.signing_mode(), MlDsaSigningMode::Hedged);
        let back_hedged2 = back_hedged.with_deterministic(false);
        assert_eq!(back_hedged2.signing_mode(), MlDsaSigningMode::Hedged);
        let sig_h3 = back_hedged2.sign_hedged(b"same message").unwrap();
        verifier.verify(b"same message", &sig_h3).unwrap();
    }
}

#[test]
fn ml_dsa_multi_signer_and_hash_envelope_end_to_end() {
    let s44 = MlDsaSigner::from_seed(iana::AlgorithmML_DSA_44, &[1u8; 32], Some(b"s44".to_vec()))
        .unwrap();
    let s65 = MlDsaSigner::from_seed(iana::AlgorithmML_DSA_65, &[2u8; 32], Some(b"s65".to_vec()))
        .unwrap();
    let v44 = MlDsaVerifier::from_cose_key(&s44.to_cose_key().unwrap()).unwrap();
    let v65 = MlDsaVerifier::from_cose_key(&s65.to_cose_key().unwrap()).unwrap();

    // Multi-signer COSE_Sign carrying an RFC 9995 Hash Envelope payload.
    let envelope = HashEnvelope::new(iana::AlgorithmSHA_256)
        .with_preimage_content_type("application/octet-stream")
        .with_payload_location("https://artifacts.example/firmware.bin");
    let mut msg = SignMessage::new(Some(vec![0xaa; 32]));
    envelope.apply_to_protected(&mut msg.protected).unwrap();
    msg.signatures.push(Signature::new());
    msg.signatures.push(Signature::new());

    let wire = msg.sign_and_encode(&[&s44, &s65], Some(b"aad")).unwrap();
    let decoded = SignMessage::verify_and_decode(&[&v44, &v65], &wire, Some(b"aad")).unwrap();
    assert_eq!(decoded.hash_envelope().unwrap(), envelope);
}

#[test]
fn ml_dsa_cose_key_round_trip_debug_and_error_paths() {
    let seed = [0x99u8; 32];
    let signer =
        MlDsaSigner::from_seed(iana::AlgorithmML_DSA_65, &seed, Some(b"id".to_vec())).unwrap();
    let exported = signer.to_cose_key().unwrap();
    assert!(exported.akp_priv().unwrap().is_none());
    assert_eq!(exported.kid().unwrap(), Some(&b"id"[..]));

    // Debug output must not reveal seed bytes.
    let s_debug = format!("{signer:?}");
    assert!(s_debug.contains("MlDsaSigner"));
    assert!(!s_debug.contains("153")); // 0x99 decimal
    let verifier = MlDsaVerifier::from_cose_key(&exported).unwrap();
    assert_eq!(verifier.to_cose_key().unwrap(), exported);
    assert!(format!("{verifier:?}").contains("MlDsaVerifier"));

    // Wrong seed lengths (including expanded secret key size 2560B) are rejected per RFC 9964 §4.
    assert!(MlDsaSigner::from_seed(iana::AlgorithmML_DSA_44, &[0u8; 31], None).is_err());
    assert!(MlDsaSigner::from_seed(iana::AlgorithmML_DSA_44, &[0u8; 33], None).is_err());
    assert!(MlDsaSigner::from_seed(iana::AlgorithmML_DSA_44, &[0u8; 2560], None).is_err());

    // Unsupported algorithms rejected.
    assert!(MlDsaSigner::from_seed(iana::AlgorithmES256, &seed, None).is_err());
    assert!(MlDsaVerifier::from_public_key(iana::AlgorithmES256, &[0u8; 1952], None).is_err());

    // Wrong public key length rejected.
    assert!(MlDsaVerifier::from_public_key(iana::AlgorithmML_DSA_65, &[0u8; 1312], None).is_err());

    // Mismatched pub vs priv rejected per RFC 9964 §7.4.
    let mut bad_pub = signer.public_key();
    bad_pub[0] ^= 0x01;
    let mismatched = Key::akp_private(iana::AlgorithmML_DSA_65, bad_pub, seed.to_vec(), None);
    let err = MlDsaSigner::from_cose_key(&mismatched).unwrap_err();
    assert!(format!("{err}").contains("RFC 9964"));

    // Wrong kty rejected.
    let mut wrong_kty = exported.clone();
    wrong_kty.set_kty(iana::KeyTypeOKP);
    assert!(MlDsaVerifier::from_cose_key(&wrong_kty).is_err());

    // key_ops enforcement.
    let mut sign_only = Key::akp_private(
        iana::AlgorithmML_DSA_65,
        signer.public_key(),
        seed.to_vec(),
        None,
    );
    sign_only.set_ops([iana::KeyOperationSign]);
    assert!(MlDsaSigner::from_cose_key(&sign_only).is_ok());
    assert!(MlDsaVerifier::from_cose_key(&sign_only).is_err());

    let mut verify_only = sign_only;
    verify_only.set_ops([iana::KeyOperationVerify]);
    assert!(MlDsaSigner::from_cose_key(&verify_only).is_err());
    assert!(MlDsaVerifier::from_cose_key(&verify_only).is_ok());

    // Truncated or malformed signature fails verify cleanly.
    assert!(verifier.verify(b"msg", &[0u8; 10]).is_err());
    assert!(verifier.verify(b"msg", &[0xffu8; 3309]).is_err());
}
