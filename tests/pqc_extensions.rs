// Tests for COSE post-quantum and modern protocol extensions:
// - RFC 9964 AKP key representation and official Appendix A.2 vector decoding
// - RFC 9679 + RFC 9964 §6 COSE Key Thumbprints
// - RFC 9995 COSE Hash Envelope
// - draft-ietf-cose-hpke-27 COSE-HPKE Integrated Encryption and Key Encryption
// - Additive `crypto-aws-lc-rs` ML-DSA support and cross-backend interop

#[path = "common/rfc9964_vectors.rs"]
mod rfc9964_vectors;

use cose2::{
    iana, ContentType, CoseMap, Encrypt0Message, EncryptMessage, Encryptor, Error, HashEnvelope,
    Header, HpkeHeaderLabels, HpkeOpener, HpkeRecipientStructure, HpkeSealed, HpkeSealer, Key,
    Label, Mac0Message, MacMessage, Macer, Recipient, RecipientAlgorithmClass, Sign1Message,
    SignMessage, Signature, Signer, Value, Verifier,
};

fn hx(s: &str) -> Vec<u8> {
    hex::decode(s.split_whitespace().collect::<String>()).unwrap()
}

// ============================================================================
// RFC 9964 AKP Key Validation & Appendix A.2 Wire Decoding
// ============================================================================

#[test]
fn akp_key_constructors_validation_and_debug_redaction() {
    let pub_bytes = vec![0x11; 1952];
    let priv_bytes = vec![0x22; 32];

    let public = Key::akp_public(iana::AlgorithmML_DSA_65, pub_bytes.clone(), Some(b"akp-1"));
    assert_eq!(public.kty().unwrap(), Some(Label::Int(iana::KeyTypeAKP)));
    assert_eq!(
        public.alg().unwrap(),
        Some(Label::Int(iana::AlgorithmML_DSA_65))
    );
    assert_eq!(public.kid().unwrap(), Some(&b"akp-1"[..]));
    assert_eq!(public.akp_pub().unwrap(), Some(pub_bytes.as_slice()));
    assert_eq!(public.akp_priv().unwrap(), None);
    let encoded_pub = public.to_vec().unwrap();
    assert_eq!(Key::from_slice(&encoded_pub).unwrap(), public);

    let private = Key::akp_private(
        iana::AlgorithmML_DSA_65,
        pub_bytes.clone(),
        priv_bytes.clone(),
        None,
    );
    assert_eq!(private.akp_pub().unwrap(), Some(pub_bytes.as_slice()));
    assert_eq!(private.akp_priv().unwrap(), Some(priv_bytes.as_slice()));
    let encoded_priv = private.to_vec().unwrap();
    assert_eq!(Key::from_slice(&encoded_priv).unwrap(), private);

    // Private bytes must not leak via Debug.
    let debug = format!("{private:?}");
    assert!(debug.contains("kty"));
    assert!(!debug.contains("34")); // 0x22 decimal
    assert!(!debug.contains("Bytes("));

    // Missing alg (RFC 9964 §3 requires alg on AKP keys).
    let mut missing_alg = Key::new();
    missing_alg.set_kty(iana::KeyTypeAKP);
    missing_alg.insert(iana::AKPKeyParameterPub, vec![1u8; 32]);
    assert!(missing_alg.validate().is_err());
    assert!(missing_alg.to_vec().is_err());

    // Missing pub (RFC 9964 §3 requires pub on AKP keys).
    let mut missing_pub = Key::new();
    missing_pub
        .set_kty(iana::KeyTypeAKP)
        .set_alg(iana::AlgorithmML_DSA_65);
    assert!(missing_pub.validate().is_err());

    // Empty pub is rejected.
    let empty_pub = Key::akp_public(iana::AlgorithmML_DSA_65, Vec::new(), None);
    assert!(empty_pub.validate().is_err());

    // Empty priv is rejected.
    let empty_priv = Key::akp_private(
        iana::AlgorithmML_DSA_65,
        pub_bytes.clone(),
        Vec::new(),
        None,
    );
    assert!(empty_priv.validate().is_err());

    // Wrong CBOR types for pub/priv are rejected.
    let mut bad_pub_type = Key::new();
    bad_pub_type
        .set_kty(iana::KeyTypeAKP)
        .set_alg(iana::AlgorithmML_DSA_65);
    bad_pub_type.insert(iana::AKPKeyParameterPub, "not-bytes");
    assert!(bad_pub_type.validate().is_err());

    let mut bad_priv_type = Key::akp_public(iana::AlgorithmML_DSA_65, pub_bytes, None);
    bad_priv_type.insert(iana::AKPKeyParameterPriv, 42i64);
    assert!(bad_priv_type.validate().is_err());
}

#[test]
fn akp_accessors_respect_the_key_type_and_ml_dsa_wire_lengths() {
    let mut symmetric = Key::new();
    symmetric.set_kty(iana::KeyTypeSymmetric);
    symmetric.insert(iana::SymmetricKeyParameterK, vec![0x42; 32]);
    assert!(symmetric.akp_pub().is_err());
    let mut okp = Key::new();
    okp.set_kty(iana::KeyTypeOKP);
    okp.insert(iana::OKPKeyParameterX, vec![0x11; 32]);
    assert!(okp.akp_priv().is_err());

    for (alg, public_len) in [
        (iana::AlgorithmML_DSA_44, 1312),
        (iana::AlgorithmML_DSA_65, 1952),
        (iana::AlgorithmML_DSA_87, 2592),
    ] {
        let short_public = Key::akp_public(alg, vec![0; public_len - 1], None);
        assert!(short_public.to_vec().is_err());
        let bad_seed = Key::akp_private(alg, vec![0; public_len], vec![0; 31], None);
        let wire = bad_seed.0.to_vec().unwrap();
        assert!(Key::from_slice(&wire).is_err());
        #[cfg(feature = "crypto-ml-dsa")]
        assert!(cose2::ml_dsa::MlDsaVerifier::from_cose_key(&bad_seed).is_err());
        #[cfg(feature = "crypto-aws-lc-rs")]
        assert!(cose2::crypto::RingVerifier::from_cose_key(&bad_seed).is_err());
    }
    let other_alg = Key::akp_private("test-kem", vec![1; 16], vec![2; 64], None);
    assert_eq!(
        Key::from_slice(&other_alg.to_vec().unwrap()).unwrap(),
        other_alg
    );
}

#[test]
fn rfc9964_appendix_a2_keys_and_sign1_messages_decode_and_match_tbs() {
    for vec in &rfc9964_vectors::RFC9964_COSE_VECTORS {
        let key_bytes = hx(vec.key_hex);
        let key = Key::from_slice(&key_bytes).unwrap();
        assert_eq!(
            key.kty().unwrap(),
            Some(Label::Int(iana::KeyTypeAKP)),
            "{}",
            vec.name
        );
        assert_eq!(
            key.alg().unwrap(),
            Some(Label::Int(vec.alg)),
            "{}",
            vec.name
        );
        assert_eq!(
            key.akp_pub().unwrap(),
            Some(hx(vec.raw_public_key_hex).as_slice()),
            "{}",
            vec.name
        );
        assert_eq!(
            key.akp_priv().unwrap(),
            Some(hx(vec.priv_hex).as_slice()),
            "{}",
            vec.name
        );
        // Canonical re-encoding round-trips cleanly.
        let recoded = key.to_vec().unwrap();
        assert_eq!(Key::from_slice(&recoded).unwrap(), key, "{}", vec.name);

        let sign1_bytes = hx(vec.sign1_hex);
        let msg = Sign1Message::from_slice(&sign1_bytes).unwrap();
        assert_eq!(
            msg.payload.as_deref(),
            Some(&b"hello post quantum signatures"[..]),
            "{}",
            vec.name
        );
        assert_eq!(
            msg.protected.alg().unwrap(),
            Some(Label::Int(vec.alg)),
            "{}",
            vec.name
        );
        assert_eq!(
            msg.protected.kid().unwrap(),
            key.kid().unwrap(),
            "{}",
            vec.name
        );
        // ToBeSigned bytes must match RFC 9964 Appendix A.2 verbatim.
        let tbs =
            Sign1Message::to_be_signed(msg.protected_raw(), &[], msg.payload.as_deref().unwrap())
                .unwrap();
        assert_eq!(tbs, hx(vec.raw_to_be_signed_hex), "{}", vec.name);
    }
}

// ============================================================================
// RFC 9679 & RFC 9964 §6 COSE Key Thumbprint
// ============================================================================

#[test]
fn rfc9679_section_6_ec2_thumbprint_input_matches_official_vector() {
    // RFC 9679 §6 official EC2 key example (with optional `kid` included).
    let key_cbor = hx(
        "A50102200121582065EDA5A12577C2BAE829437FE338701A10AAA375E1BB5B5DE108D\
         E439C08551D2258201E52ED75701163F7F9E40DDF9F341B3DC9BA860AF7E0CA7CA7E9\
         EECD0084D19C025820496BD8AFADF307E5B08C64B0421BF9DC01528A344A43BDA88FA\
         DD1669DA253EC",
    );
    let expected_input = hx(
        "A40102200121582065EDA5A12577C2BAE829437FE338701A10AAA375E1BB5B5DE\
         108DE439C08551D2258201E52ED75701163F7F9E40DDF9F341B3DC9BA860AF7E0\
         CA7CA7E9EECD0084D19C",
    );

    let key = Key::from_slice(&key_cbor).unwrap();
    let input = key.thumbprint_input().unwrap();
    assert_eq!(input, expected_input);

    // Optional attributes (`alg`, `key_ops`, `d`) must not change the thumbprint input.
    let mut with_extras = key.clone();
    with_extras
        .set_alg(iana::AlgorithmES256)
        .set_ops([iana::KeyOperationVerify]);
    with_extras.insert(iana::EC2KeyParameterD, vec![0x99u8; 32]);
    assert_eq!(with_extras.thumbprint_input().unwrap(), expected_input);

    // `thumbprint_with` passes the exact deterministic CBOR bytes to the caller's hasher.
    let len = key.thumbprint_with(|bytes| bytes.len()).unwrap();
    assert_eq!(len, expected_input.len());
}

#[cfg(any(feature = "crypto-ring", feature = "crypto-aws-lc-rs"))]
#[test]
fn thumbprint_sha256_matches_rfc9679_and_rfc9964_appendix_a2_kids() {
    // RFC 9679 §6 EC2 SHA-256 thumbprint.
    let key_cbor = hx(
        "A50102200121582065EDA5A12577C2BAE829437FE338701A10AAA375E1BB5B5DE108D\
         E439C08551D2258201E52ED75701163F7F9E40DDF9F341B3DC9BA860AF7E0CA7CA7E9\
         EECD0084D19C025820496BD8AFADF307E5B08C64B0421BF9DC01528A344A43BDA88FA\
         DD1669DA253EC",
    );
    let ec2 = Key::from_slice(&key_cbor).unwrap();
    assert_eq!(
        ec2.thumbprint_sha256().unwrap().as_slice(),
        hx("496bd8afadf307e5b08c64b0421bf9dc01528a344a43bda88fadd1669da253ec").as_slice()
    );

    // RFC 9964 Appendix A.2 ML-DSA-44/65/87 keys use their SHA-256 COSE Key Thumbprint as `kid`!
    for vec in &rfc9964_vectors::RFC9964_COSE_VECTORS {
        let key = Key::from_slice(&hx(vec.key_hex)).unwrap();
        let expected_kid = key.kid().unwrap().unwrap();
        let digest = key.thumbprint_sha256().unwrap();
        assert_eq!(digest.as_slice(), expected_kid, "{}", vec.name);

        // Public-only key without `priv` or `kid` yields the exact same thumbprint.
        let pub_only = Key::akp_public(vec.alg, hx(vec.raw_public_key_hex), None);
        assert_eq!(
            pub_only.thumbprint_sha256().unwrap(),
            digest,
            "{}",
            vec.name
        );
    }
}

#[test]
fn thumbprint_input_supports_all_rfc9679_and_rfc9964_key_types_and_rejects_invalid() {
    // OKP (kty = 1): {1: 1, -1: crv, -2: x}
    let mut okp = Key::new();
    okp.set_kty(iana::KeyTypeOKP)
        .set_kid(b"ignored".to_vec())
        .set_alg(iana::AlgorithmEd25519);
    okp.insert(iana::OKPKeyParameterCrv, iana::EllipticCurveEd25519);
    okp.insert(iana::OKPKeyParameterX, vec![0xaa; 32]);
    okp.insert(iana::OKPKeyParameterD, vec![0xbb; 32]);
    let okp_map = CoseMap::from_slice(&okp.thumbprint_input().unwrap()).unwrap();
    assert_eq!(okp_map.len(), 3);
    assert_eq!(okp_map.get_i64(iana::KeyParameterKty).unwrap(), Some(1));
    assert_eq!(okp_map.get_i64(iana::OKPKeyParameterCrv).unwrap(), Some(6));
    assert_eq!(
        okp_map.get_bytes(iana::OKPKeyParameterX).unwrap(),
        Some(&[0xaa; 32][..])
    );

    // RSA (kty = 3): {1: 3, -1: n, -2: e}
    let mut rsa = Key::new();
    rsa.set_kty(iana::KeyTypeRSA).set_alg(iana::AlgorithmRS256);
    rsa.insert(iana::RSAKeyParameterN, vec![1, 2, 3, 4]);
    rsa.insert(iana::RSAKeyParameterE, vec![1, 0, 1]);
    rsa.insert(iana::RSAKeyParameterD, vec![9, 9, 9]);
    let rsa_map = CoseMap::from_slice(&rsa.thumbprint_input().unwrap()).unwrap();
    assert_eq!(rsa_map.len(), 3);
    assert_eq!(
        rsa_map.get_bytes(iana::RSAKeyParameterN).unwrap(),
        Some(&[1u8, 2, 3, 4][..])
    );
    assert_eq!(
        rsa_map.get_bytes(iana::RSAKeyParameterE).unwrap(),
        Some(&[1u8, 0, 1][..])
    );

    // Symmetric (kty = 4): {1: 4, -1: k}
    let mut sym = Key::new();
    sym.set_kty(iana::KeyTypeSymmetric)
        .set_alg(iana::AlgorithmA128GCM);
    sym.insert(iana::SymmetricKeyParameterK, vec![0x42; 16]);
    let sym_map = CoseMap::from_slice(&sym.thumbprint_input().unwrap()).unwrap();
    assert_eq!(sym_map.len(), 2);
    assert_eq!(
        sym_map.get_bytes(iana::SymmetricKeyParameterK).unwrap(),
        Some(&[0x42; 16][..])
    );

    // HSS-LMS (kty = 5): {1: 5, -1: pub}
    let mut hss = Key::new();
    hss.set_kty(iana::KeyTypeHSS_LMS).set_kid(b"hss".to_vec());
    hss.insert(iana::HSS_LMSKeyParameterPub, vec![0x55; 60]);
    let hss_map = CoseMap::from_slice(&hss.thumbprint_input().unwrap()).unwrap();
    assert_eq!(hss_map.len(), 2);
    assert_eq!(
        hss_map.get_bytes(iana::HSS_LMSKeyParameterPub).unwrap(),
        Some(&[0x55; 60][..])
    );

    // AKP (kty = 7): {1: 7, 3: alg, -1: pub} (RFC 9964 §6)
    let akp = Key::akp_private(
        iana::AlgorithmML_DSA_65,
        vec![0x77; 1952],
        vec![0x88; 32],
        Some(b"k"),
    );
    let akp_map = CoseMap::from_slice(&akp.thumbprint_input().unwrap()).unwrap();
    assert_eq!(akp_map.len(), 3);
    assert_eq!(akp_map.get_i64(iana::KeyParameterKty).unwrap(), Some(7));
    assert_eq!(
        akp_map.get_i64(iana::KeyParameterAlg).unwrap(),
        Some(iana::AlgorithmML_DSA_65)
    );
    assert_eq!(
        akp_map.get_bytes(iana::AKPKeyParameterPub).unwrap(),
        Some(&[0x77; 1952][..])
    );

    // Negative cases:
    // 1. Compressed EC2 y (bool) is rejected per RFC 9679 §4.2.
    let mut ec2_compressed = Key::new();
    ec2_compressed.set_kty(iana::KeyTypeEC2);
    ec2_compressed.insert(iana::EC2KeyParameterCrv, iana::EllipticCurveP_256);
    ec2_compressed.insert(iana::EC2KeyParameterX, vec![1u8; 32]);
    ec2_compressed.insert(iana::EC2KeyParameterY, true);
    let err = ec2_compressed.thumbprint_input().unwrap_err();
    assert!(format!("{err}").contains("uncompressed y"));

    // 2. Non-bstr EC2 y and missing EC2 y are rejected.
    let mut ec2_bad_y = ec2_compressed.clone();
    ec2_bad_y.insert(iana::EC2KeyParameterY, 123i64);
    assert!(ec2_bad_y.thumbprint_input().is_err());
    let mut ec2_no_y = ec2_compressed;
    ec2_no_y.remove(iana::EC2KeyParameterY);
    assert!(ec2_no_y.thumbprint_input().is_err());

    // 3. Text kty is rejected.
    let mut text_kty = Key::new();
    text_kty.set_kty("AKP");
    assert!(text_kty.thumbprint_input().is_err());

    // 4. Text alg on AKP is rejected by thumbprint_input.
    let text_alg_akp = Key::akp_public("ML-DSA-65", vec![1u8; 32], None);
    assert!(text_alg_akp.thumbprint_input().is_err());

    // 5. Text crv on OKP is rejected.
    let mut text_crv = Key::new();
    text_crv.set_kty(iana::KeyTypeOKP);
    text_crv.insert(iana::OKPKeyParameterCrv, "Ed25519");
    text_crv.insert(iana::OKPKeyParameterX, vec![1u8; 32]);
    assert!(text_crv.thumbprint_input().is_err());

    // 6. Missing required bytes / unsupported kty.
    let mut missing_x = Key::new();
    missing_x.set_kty(iana::KeyTypeOKP);
    missing_x.insert(iana::OKPKeyParameterCrv, iana::EllipticCurveEd25519);
    assert!(missing_x.thumbprint_input().is_err());

    let mut unsupported_kty = Key::new();
    unsupported_kty.set_kty(iana::KeyTypeWalnutDSA);
    assert!(unsupported_kty.thumbprint_input().is_err());
}

// ============================================================================
// RFC 9995 COSE Hash Envelope
// ============================================================================

struct ToySigner;
impl Signer for ToySigner {
    fn alg(&self) -> Option<Label> {
        Some(iana::AlgorithmML_DSA_65.into())
    }
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, Error> {
        let mut sig = vec![0x5a; 32];
        for (i, b) in data.iter().enumerate() {
            sig[i % 32] ^= *b;
        }
        Ok(sig)
    }
}
impl Verifier for ToySigner {
    fn alg(&self) -> Option<Label> {
        Some(iana::AlgorithmML_DSA_65.into())
    }
    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), Error> {
        if self.sign(data)? == signature {
            Ok(())
        } else {
            Err(Error::verify("toy signature mismatch"))
        }
    }
}

struct ToyMacer;
impl Macer for ToyMacer {
    fn alg(&self) -> Option<Label> {
        Some(iana::AlgorithmHMAC_256_256.into())
    }
    fn mac_create(&self, data: &[u8]) -> Result<Vec<u8>, Error> {
        let mut tag = vec![0xa5; 16];
        for (i, b) in data.iter().enumerate() {
            tag[i % 16] ^= *b;
        }
        Ok(tag)
    }
    fn mac_verify(&self, data: &[u8], tag: &[u8]) -> Result<(), Error> {
        if self.mac_create(data)? == tag {
            Ok(())
        } else {
            Err(Error::verify("toy mac mismatch"))
        }
    }
}

#[test]
fn rfc9995_hash_envelope_works_across_sign1_sign_mac0_mac() {
    let envelope = HashEnvelope::new(iana::AlgorithmSHA_256)
        .with_preimage_content_type("application/spdx+json")
        .with_payload_location("https://sbom.example/manifest.spdx.json");
    let digest = vec![0x93; 32];

    // Sign1Message
    let mut s1 = Sign1Message::new(Some(digest.clone()));
    envelope.apply_to_protected(&mut s1.protected).unwrap();
    let wire = s1.sign_and_encode(&ToySigner, None).unwrap();
    let decoded = Sign1Message::verify_and_decode(&ToySigner, &wire, None).unwrap();
    assert_eq!(decoded.hash_envelope().unwrap(), envelope);
    assert_eq!(
        decoded.protected.payload_hash_alg().unwrap(),
        Some(iana::AlgorithmSHA_256)
    );
    assert_eq!(
        decoded.protected.preimage_content_type().unwrap(),
        Some(ContentType::Text("application/spdx+json".into()))
    );
    assert_eq!(
        decoded.protected.payload_location().unwrap(),
        Some("https://sbom.example/manifest.spdx.json")
    );

    // Numeric CoAP Content-Format in preimage-content-type (259) on SignMessage
    let numeric_env = HashEnvelope::new(iana::AlgorithmSHA_384).with_preimage_content_type(50u16);
    let mut sign = SignMessage::new(Some(digest.clone()));
    numeric_env.apply_to_protected(&mut sign.protected).unwrap();
    sign.signatures.push(Signature::new());
    let wire = sign.sign_and_encode(&[&ToySigner], None).unwrap();
    let decoded = SignMessage::verify_and_decode(&[&ToySigner], &wire, None).unwrap();
    assert_eq!(decoded.hash_envelope().unwrap(), numeric_env);

    // Mac0Message
    let minimal_env = HashEnvelope::new(iana::AlgorithmSHA_256);
    let mut m0 = Mac0Message::new(Some(digest.clone()));
    minimal_env.apply_to_protected(&mut m0.protected).unwrap();
    let wire = m0.compute_and_encode(&ToyMacer, None).unwrap();
    let decoded = Mac0Message::verify_and_decode(&ToyMacer, &wire, None).unwrap();
    assert_eq!(decoded.hash_envelope().unwrap(), minimal_env);

    // MacMessage
    let mut mac = MacMessage::new(Some(digest));
    envelope.apply_to_protected(&mut mac.protected).unwrap();
    let mut recipient = Recipient::new();
    recipient.unprotected.set_alg(iana::AlgorithmDirect);
    recipient.ciphertext = Some(Vec::new());
    mac.recipients.push(recipient);
    let wire = mac.compute_and_encode(&ToyMacer, None).unwrap();
    let decoded = MacMessage::verify_and_decode(&ToyMacer, &wire, None).unwrap();
    assert_eq!(decoded.hash_envelope().unwrap(), envelope);
}

#[test]
fn rfc9995_hash_envelope_enforces_placement_and_content_type_restrictions() {
    let envelope = HashEnvelope::new(iana::AlgorithmSHA_256);

    // Content type (3) in protected is rejected by apply_to_protected.
    let mut with_ct = Header::new();
    with_ct.set_content_type("application/cbor");
    assert!(envelope.apply_to_protected(&mut with_ct).is_err());
    assert!(with_ct.payload_hash_alg().unwrap().is_none());

    // Invalid media type in preimage-content-type fails WITHOUT mutating protected.
    let bad_env = HashEnvelope::new(iana::AlgorithmSHA_256)
        .with_preimage_content_type("not a valid media type");
    let mut clean = Header::new();
    assert!(bad_env.apply_to_protected(&mut clean).is_err());
    assert!(clean.is_empty());

    // Content type (3) in unprotected or protected is rejected by from_headers.
    let mut prot = Header::new();
    envelope.apply_to_protected(&mut prot).unwrap();
    let mut unprot_ct = Header::new();
    unprot_ct.set_content_type(60u16);
    assert!(HashEnvelope::from_headers(&prot, &unprot_ct).is_err());

    let mut prot_ct = prot.clone();
    prot_ct.set_content_type(60u16);
    assert!(HashEnvelope::from_headers(&prot_ct, &Header::new()).is_err());

    // 258, 259, 260 in unprotected are all rejected.
    for mutate in [
        |h: &mut Header| {
            h.set_payload_hash_alg(iana::AlgorithmSHA_256);
        },
        |h: &mut Header| {
            h.set_preimage_content_type("application/json");
        },
        |h: &mut Header| {
            h.set_payload_location("https://example.invalid");
        },
    ] {
        let mut unprot = Header::new();
        mutate(&mut unprot);
        assert!(HashEnvelope::from_headers(&prot, &unprot).is_err());
    }

    // Missing 258 in protected is rejected.
    assert!(HashEnvelope::from_headers(&Header::new(), &Header::new()).is_err());

    // Out-of-range integer in 259 and wrong types in 258/259/260 are rejected.
    let mut bad_uint = prot.clone();
    bad_uint.insert(iana::HeaderParameterPreimageContentType, 70_000i64);
    assert!(HashEnvelope::from_headers(&bad_uint, &Header::new()).is_err());

    let mut bad_259_type = prot.clone();
    bad_259_type.insert(iana::HeaderParameterPreimageContentType, vec![1u8, 2]);
    assert!(HashEnvelope::from_headers(&bad_259_type, &Header::new()).is_err());

    let mut bad_260_type = prot.clone();
    bad_260_type.insert(iana::HeaderParameterPayloadLocation, 123i64);
    assert!(HashEnvelope::from_headers(&bad_260_type, &Header::new()).is_err());

    // Mutating protected header after signing invalidates `hash_envelope()` via validate_layer.
    let mut msg = Sign1Message::new(Some(vec![0x11; 32]));
    envelope.apply_to_protected(&mut msg.protected).unwrap();
    msg.sign(&ToySigner, None).unwrap();
    msg.protected.set_payload_hash_alg(iana::AlgorithmSHA_512);
    assert!(msg.hash_envelope().is_err());
}

#[test]
fn hash_envelope_replaces_old_hints_and_rejects_non_hash_algorithms() {
    let mut header = Header::new();
    header.set_kid(b"issuer".to_vec());
    let mut previous = HashEnvelope::new(iana::AlgorithmSHA_256)
        .with_preimage_content_type("text/plain")
        .with_payload_location("old-document");
    previous.apply_to_protected(&mut header).unwrap();
    let replacement = HashEnvelope::new(iana::AlgorithmSHA_384);
    replacement.apply_to_protected(&mut header).unwrap();
    assert_eq!(
        HashEnvelope::from_headers(&header, &Header::new()).unwrap(),
        replacement
    );
    assert_eq!(header.kid().unwrap(), Some(&b"issuer"[..]));

    let mut critical_location = header.clone();
    previous.apply_to_protected(&mut critical_location).unwrap();
    critical_location.set_crit([iana::HeaderParameterPayloadLocation]);
    let before = critical_location.clone();
    assert!(replacement
        .apply_to_protected(&mut critical_location)
        .is_err());
    assert_eq!(critical_location, before);

    previous.hash_alg = iana::AlgorithmA128GCM;
    let before = header.clone();
    assert!(previous.apply_to_protected(&mut header).is_err());
    assert_eq!(header, before);
    header.set_payload_hash_alg(iana::AlgorithmML_DSA_65);
    assert!(HashEnvelope::from_headers(&header, &Header::new()).is_err());
}

// ============================================================================
// COSE-HPKE Protocol Abstraction Layer (draft-ietf-cose-hpke-27)
// ============================================================================

const DRAFT_HPKE_EK: i64 = -4;
const DRAFT_HPKE_PSK_ID: i64 = -5;
const DRAFT_HPKE_0: i64 = 35;
const DRAFT_HPKE_0_KE: i64 = 46;

struct ToyHpke {
    labels: HpkeHeaderLabels,
    alg: Option<i64>,
    kid: Option<Vec<u8>>,
    psk_id: Option<Vec<u8>>,
    secret: Vec<u8>,
    crit: Vec<Label>,
}

impl ToyHpke {
    fn new(alg: i64, kid: Option<&[u8]>, psk_id: Option<&[u8]>) -> Self {
        Self {
            labels: HpkeHeaderLabels::new(DRAFT_HPKE_EK, DRAFT_HPKE_PSK_ID),
            alg: Some(alg),
            kid: kid.map(ToOwned::to_owned),
            psk_id: psk_id.map(ToOwned::to_owned),
            secret: b"toy-hpke-key-material".to_vec(),
            crit: Vec::new(),
        }
    }

    fn keystream_byte(&self, enc: &[u8], info: &[u8], aad: &[u8], idx: usize) -> u8 {
        let mut acc = (idx as u8).wrapping_mul(31) ^ 0x5c;
        for b in &self.secret {
            acc = acc.wrapping_add(*b).rotate_left(1);
        }
        for b in enc {
            acc ^= *b;
        }
        for b in info {
            acc = acc.wrapping_add(*b);
        }
        for b in aad {
            acc ^= b.rotate_right(3);
        }
        if let Some(psk_id) = &self.psk_id {
            for b in psk_id {
                acc = acc.wrapping_add(*b);
            }
        }
        acc
    }

    fn mac_tag(&self, enc: &[u8], info: &[u8], aad: &[u8], ct: &[u8]) -> [u8; 8] {
        let mut tag = [0x3du8; 8];
        for (i, b) in enc
            .iter()
            .chain(info)
            .chain(aad)
            .chain(ct)
            .chain(&self.secret)
            .enumerate()
        {
            tag[i % 8] ^= b.wrapping_add((i & 0xff) as u8);
        }
        if let Some(psk_id) = &self.psk_id {
            for (i, b) in psk_id.iter().enumerate() {
                tag[i % 8] ^= *b;
            }
        }
        tag
    }
}

impl HpkeSealer for ToyHpke {
    fn header_labels(&self) -> HpkeHeaderLabels {
        self.labels.clone()
    }
    fn alg(&self) -> Option<Label> {
        self.alg.map(Label::Int)
    }
    fn kid(&self) -> Option<&[u8]> {
        self.kid.as_deref()
    }
    fn psk_id(&self) -> Option<&[u8]> {
        self.psk_id.as_deref()
    }
    fn seal(&self, info: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<HpkeSealed, Error> {
        let enc = b"ephemeral-kem-enc-32-bytes-01234".to_vec();
        let mut ct: Vec<u8> = plaintext
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ self.keystream_byte(&enc, info, aad, i))
            .collect();
        let tag = self.mac_tag(&enc, info, aad, &ct);
        ct.extend_from_slice(&tag);
        Ok(HpkeSealed {
            enc,
            ciphertext: ct,
        })
    }
}

impl HpkeOpener for ToyHpke {
    fn header_labels(&self) -> HpkeHeaderLabels {
        self.labels.clone()
    }
    fn alg(&self) -> Option<Label> {
        self.alg.map(Label::Int)
    }
    fn kid(&self) -> Option<&[u8]> {
        self.kid.as_deref()
    }
    fn psk_id(&self) -> Option<&[u8]> {
        self.psk_id.as_deref()
    }
    fn understood_critical_headers(&self) -> &[Label] {
        &self.crit
    }
    fn open(
        &self,
        enc: &[u8],
        info: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, Error> {
        if ciphertext.len() < 8 {
            return Err(Error::verify("ciphertext too short"));
        }
        let (ct, tag) = ciphertext.split_at(ciphertext.len() - 8);
        if self.mac_tag(enc, info, aad, ct) != tag {
            return Err(Error::verify("HPKE authentication tag mismatch"));
        }
        Ok(ct
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ self.keystream_byte(enc, info, aad, i))
            .collect())
    }
}

struct ToyAeadEncryptor {
    key: Vec<u8>,
}
impl Encryptor for ToyAeadEncryptor {
    fn alg(&self) -> Option<Label> {
        Some(iana::AlgorithmA128GCM.into())
    }
    fn nonce_size(&self) -> usize {
        12
    }
    fn encrypt(&self, nonce: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
        let mut out: Vec<u8> = plaintext
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ self.key[i % self.key.len()] ^ nonce[i % nonce.len()])
            .collect();
        let mut tag = [0u8; 4];
        for (i, b) in aad.iter().chain(&out).chain(&self.key).enumerate() {
            tag[i % 4] ^= *b;
        }
        out.extend_from_slice(&tag);
        Ok(out)
    }
    fn decrypt(&self, nonce: &[u8], ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
        if ciphertext.len() < 4 {
            return Err(Error::verify("short ciphertext"));
        }
        let (ct, tag) = ciphertext.split_at(ciphertext.len() - 4);
        let mut expected = [0u8; 4];
        for (i, b) in aad.iter().chain(ct).chain(&self.key).enumerate() {
            expected[i % 4] ^= *b;
        }
        if expected != tag {
            return Err(Error::verify("AEAD tag mismatch"));
        }
        Ok(ct
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ self.key[i % self.key.len()] ^ nonce[i % nonce.len()])
            .collect())
    }
}

#[test]
fn hpke_header_labels_validation() {
    assert!(HpkeHeaderLabels::new(DRAFT_HPKE_EK, DRAFT_HPKE_PSK_ID)
        .validate()
        .is_ok());
    assert!(HpkeHeaderLabels::new(-65537, -65538).validate().is_ok());
    assert!(HpkeHeaderLabels::new(8, 18).validate().is_ok());
    assert!(HpkeHeaderLabels::new("ek", "psk_id").validate().is_ok());

    // Duplicate ek/psk_id rejected.
    assert!(HpkeHeaderLabels::new(-4, -4).validate().is_err());

    // Collisions with reserved or registered non-HPKE COSE header parameters rejected.
    for reserved in [
        iana::HeaderAlgorithmParameterC5uSender,
        iana::HeaderAlgorithmParameterPartyUNonce,
        iana::HeaderAlgorithmParameterSalt,
        iana::HeaderAlgorithmParameterStaticKeyId,
        iana::HeaderAlgorithmParameterEphemeralKey,
        iana::HeaderParameterReserved,
        iana::HeaderParameterAlg,
        iana::HeaderParameterCrit,
        iana::HeaderParameterContentType,
        iana::HeaderParameterKid,
        iana::HeaderParameterIV,
        iana::HeaderParameterPartialIV,
        iana::HeaderParameterCounterSignature,
        iana::HeaderParameterCounterSignature0,
        iana::HeaderParameterKidContext,
        iana::HeaderParameterTyp,
        iana::HeaderParameterSdClaims,
        iana::HeaderParameterC5c,
        iana::HeaderParameterX5Chain,
        iana::HeaderParameterSdAlg,
        iana::HeaderParameterSdAeadEncryptedClaims,
        iana::HeaderParameterSdAead,
        iana::HeaderParameterCuphNonce,
        iana::HeaderParameterPayloadHashAlg,
        iana::HeaderParameterX5Ts,
        iana::HeaderParameterSrCms,
        iana::HeaderParameterSigPl,
        iana::HeaderParameterSrAts,
        iana::HeaderParameterAdoTst,
        iana::HeaderParameterSigPId,
        iana::HeaderParameterSigD,
        iana::HeaderParameterUHeaders,
        iana::HeaderParameter3161Ttc,
        iana::HeaderParameterReceipts,
    ] {
        assert!(HpkeHeaderLabels::new(reserved, -5).validate().is_err());
        assert!(HpkeHeaderLabels::new(-4, reserved).validate().is_err());
    }
}

#[test]
fn hpke_recipient_structure_round_trips_and_preserves_non_canonical_protected_raw() {
    let mut protected = Header::new();
    protected.set_alg(DRAFT_HPKE_0_KE).set_kid(b"bob".to_vec());

    let structure = HpkeRecipientStructure::new(
        iana::AlgorithmA128GCM,
        protected.clone(),
        b"extra-info".to_vec(),
    );
    assert!(structure.protected_raw().is_none());
    let wire = structure.to_vec().unwrap();
    let decoded = HpkeRecipientStructure::from_slice(&wire).unwrap();
    assert_eq!(decoded, structure);
    assert!(decoded.protected_raw().is_some());
    assert_eq!(decoded.to_vec().unwrap(), wire);

    // Non-canonical protected_raw bytes (e.g. non-minimal integer 1 encoded as 18 01 inside {1: 46})
    // decoded inside a Recipient must be preserved verbatim in Recipient_structure!
    // Map {1: 46} with non-minimal key 0x18 0x01: a1 18 01 18 2e
    let non_canonical_prot = hx("a11801182e");
    let recipient_wire = cbor2::to_vec(&Value::Array(vec![
        Value::Bytes(non_canonical_prot.clone()),
        Value::Map(vec![]),
        Value::Bytes(vec![0xaa; 16]),
    ]))
    .unwrap();
    let recipient = Recipient::from_slice(&recipient_wire).unwrap();
    let from_rcpt = recipient
        .hpke_recipient_structure(iana::AlgorithmA128GCM, Some(b"info"))
        .unwrap();
    assert_eq!(
        from_rcpt.protected_raw(),
        Some(non_canonical_prot.as_slice())
    );
    let encoded_struct = from_rcpt.to_vec().unwrap();
    let decoded_struct = HpkeRecipientStructure::from_slice(&encoded_struct).unwrap();
    assert_eq!(
        decoded_struct.protected_raw(),
        Some(non_canonical_prot.as_slice())
    );

    // Mutating `protected` after capturing `protected_raw` fails on serialize.
    let mut mutated = decoded_struct;
    mutated.protected.set_alg(DRAFT_HPKE_0);
    assert!(mutated.to_vec().is_err());

    // Malformed Recipient_structure CBOR inputs are rejected.
    let wrong_ctx = cbor2::to_vec(&Value::Array(vec![
        Value::Text("Wrong Context".into()),
        Value::from(1i64),
        Value::Bytes(vec![]),
        Value::Bytes(vec![]),
    ]))
    .unwrap();
    assert!(HpkeRecipientStructure::from_slice(&wrong_ctx).is_err());

    let too_short = cbor2::to_vec(&Value::Array(vec![
        Value::Text("HPKE Recipient".into()),
        Value::from(1i64),
        Value::Bytes(vec![]),
    ]))
    .unwrap();
    assert!(HpkeRecipientStructure::from_slice(&too_short).is_err());

    let too_long = cbor2::to_vec(&Value::Array(vec![
        Value::Text("HPKE Recipient".into()),
        Value::from(1i64),
        Value::Bytes(vec![]),
        Value::Bytes(vec![]),
        Value::Bytes(vec![]),
    ]))
    .unwrap();
    assert!(HpkeRecipientStructure::from_slice(&too_long).is_err());
}

#[test]
fn hpke_encrypt0_integrated_mode_base_psk_detached_and_async_round_trips() {
    // 1. mode_base embedded sync round-trip
    let hpke_base = ToyHpke::new(DRAFT_HPKE_0, Some(b"bob"), None);
    let mut msg = Encrypt0Message::new(Some(b"secret integrated payload".to_vec()));
    let wire = msg
        .hpke_encrypt_and_encode(&hpke_base, Some(b"ext-aad"), Some(b"app-info"))
        .unwrap();
    assert_eq!(msg.protected.alg().unwrap(), Some(Label::Int(DRAFT_HPKE_0)));
    assert_eq!(msg.unprotected.kid().unwrap(), Some(&b"bob"[..]));
    assert!(msg.unprotected.get_bytes(DRAFT_HPKE_EK).unwrap().is_some());
    assert!(msg
        .protected
        .get_bytes(DRAFT_HPKE_PSK_ID)
        .unwrap()
        .is_none());

    let opened = Encrypt0Message::hpke_decrypt_and_decode(
        &hpke_base,
        &wire,
        Some(b"ext-aad"),
        Some(b"app-info"),
    )
    .unwrap();
    assert_eq!(
        opened.payload.as_deref(),
        Some(&b"secret integrated payload"[..])
    );
    // Wrong info or AAD fails decryption.
    assert!(Encrypt0Message::hpke_decrypt_and_decode(
        &hpke_base,
        &wire,
        Some(b"ext-aad"),
        Some(b"wrong"),
    )
    .is_err());
    assert!(
        Encrypt0Message::hpke_decrypt_and_decode(&hpke_base, &wire, None, Some(b"app-info"),)
            .is_err()
    );

    // Embedded vs detached decryption guard.
    assert!(Encrypt0Message::hpke_decrypt_detached_and_decode(
        &hpke_base,
        &wire,
        msg.ciphertext(),
        Some(b"ext-aad"),
        Some(b"app-info"),
    )
    .is_err());

    // 2. mode_psk detached round-trip (with `psk_id` listed in `crit`)
    let hpke_psk = ToyHpke::new(DRAFT_HPKE_0, Some(b"bob"), Some(b"psk-42"));
    let mut det = Encrypt0Message::new(Some(b"detached psk".to_vec()));
    det.protected.insert(DRAFT_HPKE_PSK_ID, b"psk-42".to_vec());
    det.protected.set_crit([Label::Int(DRAFT_HPKE_PSK_ID)]);
    let (det_wire, det_ct) = det
        .hpke_encrypt_detached_and_encode(&hpke_psk, Some(b"aad"), None)
        .unwrap();
    let opened_det = Encrypt0Message::hpke_decrypt_detached_and_decode(
        &hpke_psk,
        &det_wire,
        &det_ct,
        Some(b"aad"),
        None,
    )
    .unwrap();
    assert_eq!(opened_det.payload.as_deref(), Some(&b"detached psk"[..]));
    assert!(
        Encrypt0Message::hpke_decrypt_and_decode(&hpke_psk, &det_wire, Some(b"aad"), None).is_err()
    );

    // Wrong expected psk_id or mode_base opener rejects mode_psk message.
    let wrong_psk = ToyHpke::new(DRAFT_HPKE_0, Some(b"bob"), Some(b"psk-99"));
    assert!(Encrypt0Message::hpke_decrypt_detached_and_decode(
        &wrong_psk,
        &det_wire,
        &det_ct,
        Some(b"aad"),
        None,
    )
    .is_err());
    assert!(Encrypt0Message::hpke_decrypt_detached_and_decode(
        &hpke_base,
        &det_wire,
        &det_ct,
        Some(b"aad"),
        None,
    )
    .is_err());

    // 3. Two-step / async prepare -> seal -> set -> decode -> prepare_decryption -> open
    let labels = HpkeHeaderLabels::new(DRAFT_HPKE_EK, DRAFT_HPKE_PSK_ID);
    let mut async_msg = Encrypt0Message::new(Some(b"async hpke".to_vec()));
    let ctx = async_msg
        .prepare_hpke_encryption(
            &labels,
            Some(DRAFT_HPKE_0.into()),
            Some(b"bob"),
            Some(b"psk-42"),
            Some(b"aad"),
            Some(b"info"),
        )
        .unwrap();
    assert_eq!(ctx.info, b"info");
    assert_eq!(ctx.psk_id.as_deref(), Some(&b"psk-42"[..]));
    let sealed = hpke_psk.seal(&ctx.info, &ctx.aad, b"async hpke").unwrap();
    async_msg
        .set_hpke_ciphertext(&labels, sealed.enc, sealed.ciphertext, false)
        .unwrap();
    let encoded = async_msg.to_vec().unwrap();

    let decoded = Encrypt0Message::from_slice(&encoded).unwrap();
    let dctx = decoded
        .prepare_hpke_decryption(
            &labels,
            Some(DRAFT_HPKE_0.into()),
            Some(b"psk-42"),
            Some(b"aad"),
            Some(b"info"),
        )
        .unwrap();
    let recovered = hpke_psk
        .open(&dctx.enc, &dctx.info, &dctx.aad, decoded.ciphertext())
        .unwrap();
    assert_eq!(recovered, b"async hpke");
}

#[test]
fn hpke_recipient_key_encryption_mode_base_psk_and_async_round_trips() {
    // Non-exhaustive class check.
    let class = RecipientAlgorithmClass::HpkeKeyEncryption;
    assert_eq!(class, RecipientAlgorithmClass::HpkeKeyEncryption);

    let cek = vec![0x77; 16];
    let content_enc = ToyAeadEncryptor { key: cek.clone() };
    let hpke = ToyHpke::new(DRAFT_HPKE_0_KE, Some(b"bob"), Some(b"psk-id-1"));

    // Build COSE_Encrypt with HPKE-wrapped CEK in COSE_Recipient.
    let mut encrypt_msg = EncryptMessage::new(Some(b"multi-recipient content".to_vec()));
    encrypt_msg.unprotected.set_iv(vec![0x12; 12]);

    let mut recipient = Recipient::new();
    recipient
        .hpke_encrypt_cek(
            &hpke,
            iana::AlgorithmA128GCM,
            &cek,
            Some(b"extra"),
            Some(b"rcpt-aad"),
        )
        .unwrap();
    // In Key Encryption mode, `kid` MUST be placed in protected so it enters Recipient_structure.
    assert_eq!(recipient.protected.kid().unwrap(), Some(&b"bob"[..]));
    assert_eq!(recipient.unprotected.kid().unwrap(), None);
    assert_eq!(
        recipient.protected.alg().unwrap(),
        Some(Label::Int(DRAFT_HPKE_0_KE))
    );
    assert!(recipient
        .unprotected
        .get_bytes(DRAFT_HPKE_EK)
        .unwrap()
        .is_some());

    encrypt_msg.recipients.push(recipient);
    let wire = encrypt_msg
        .encrypt_and_encode(&content_enc, Some(b"msg-aad"))
        .unwrap();

    // Decode COSE_Encrypt, unwrap CEK via HPKE, decrypt content.
    let decoded = EncryptMessage::from_slice(&wire).unwrap();
    let layer_alg = decoded.protected.alg().unwrap().unwrap();
    let unwrapped_cek = decoded.recipients[0]
        .hpke_decrypt_cek(&hpke, layer_alg.clone(), Some(b"extra"), Some(b"rcpt-aad"))
        .unwrap();
    assert_eq!(unwrapped_cek, cek);

    // Binding check: wrong next_layer_alg changes Recipient_structure info and fails open().
    assert!(decoded.recipients[0]
        .hpke_decrypt_cek(
            &hpke,
            iana::AlgorithmA256GCM,
            Some(b"extra"),
            Some(b"rcpt-aad"),
        )
        .is_err());

    let content_dec = ToyAeadEncryptor { key: unwrapped_cek };
    let decrypted =
        EncryptMessage::decrypt_and_decode(&content_dec, &wire, Some(b"msg-aad")).unwrap();
    assert_eq!(
        decrypted.payload.as_deref(),
        Some(&b"multi-recipient content"[..])
    );

    // Two-step / async Recipient HPKE CEK wrapping & unwrapping.
    let labels = HpkeHeaderLabels::new(DRAFT_HPKE_EK, DRAFT_HPKE_PSK_ID);
    let mut async_rcpt = Recipient::new();
    let ctx = async_rcpt
        .prepare_hpke_cek_encryption(
            &labels,
            Some(DRAFT_HPKE_0_KE.into()),
            Some(b"bob"),
            Some(b"psk-id-1"),
            iana::AlgorithmA128GCM,
            Some(b"extra"),
            Some(b"rcpt-aad"),
        )
        .unwrap();
    let sealed = hpke.seal(&ctx.info, &ctx.aad, &cek).unwrap();
    async_rcpt
        .set_hpke_encrypted_cek(&labels, sealed.enc, sealed.ciphertext)
        .unwrap();
    let rcpt_wire = async_rcpt.to_vec().unwrap();

    let rcpt_decoded = Recipient::from_slice(&rcpt_wire).unwrap();
    let dctx = rcpt_decoded
        .prepare_hpke_cek_decryption(
            &labels,
            Some(DRAFT_HPKE_0_KE.into()),
            Some(b"psk-id-1"),
            iana::AlgorithmA128GCM,
            Some(b"extra"),
            Some(b"rcpt-aad"),
            &[],
        )
        .unwrap();
    assert_eq!(
        dctx.info,
        rcpt_decoded
            .hpke_recipient_structure(iana::AlgorithmA128GCM, Some(b"extra"))
            .unwrap()
            .to_vec()
            .unwrap()
    );
    let opened_cek = hpke
        .open(
            &dctx.enc,
            &dctx.info,
            &dctx.aad,
            rcpt_decoded.ciphertext.as_deref().unwrap(),
        )
        .unwrap();
    assert_eq!(opened_cek, cek);
}

#[test]
fn draft_ietf_cose_hpke_27_section_5_wire_examples_decode_cleanly() {
    let labels = HpkeHeaderLabels::new(DRAFT_HPKE_EK, DRAFT_HPKE_PSK_ID);

    // Section 5.1 COSE_Encrypt0 example (alg = 35, kid = "bob", ek = -4).
    let encrypt0_hex = "\
        d08344a1011823a20443626f622358410457229bdd99407b384a9e59fa15\
        53224d58b106e9ebebdaa06d2126bd96757674847669966ecb0dcdf21af5\
        623f19f0b799b0cddf3ee930b739dd474f6282de0158253f3c1595e9d252\
        e816215a9ce73f47ba4b57acb06ecc39ca5a03a14108bbe7807af5688d61";
    let encrypt0 = Encrypt0Message::from_slice(&hx(encrypt0_hex)).unwrap();
    assert_eq!(encrypt0.protected.alg().unwrap(), Some(Label::Int(35)));
    assert_eq!(encrypt0.unprotected.kid().unwrap(), Some(&b"bob"[..]));
    let dctx = encrypt0
        .prepare_hpke_decryption(&labels, Some(35i64.into()), None, None, None)
        .unwrap();
    assert_eq!(dctx.enc.len(), 65);
    assert_eq!(dctx.enc[0], 0x04);
    assert!(dctx.info.is_empty());
    assert!(dctx.psk_id.is_none());
    // Enc_structure("Encrypt0", h'a1011823', h'')
    assert_eq!(
        dctx.aad,
        cbor2::to_canonical_vec(&Value::Array(vec![
            Value::Text("Encrypt0".into()),
            Value::Bytes(hx("a1011823")),
            Value::Bytes(Vec::new()),
        ]))
        .unwrap()
    );

    // Section 5.2 COSE_Encrypt + COSE_Recipient example (outer alg = 1, recipient alg = 46, kid = "bob").
    let encrypt_hex = "\
        d8608443a10101a1055089115f10ecc1c7fd834442cb87929bc15825534d\
        b92f5366e3cadd096774a9576bb8d8867e75ea38c329ecfc7b8793c5a4ae\
        9603e5b0b6818349a201182e0443626f62a12358410417cd85837981ddb1\
        4963061ab5fb7308988eb922f87cf6cf6ef83556f7657922c9815947e41b\
        9bc932e48c6f1c4677d9a5506a30d694587628b5193a4cde2f3f58204b50\
        8a340e463c317f4e62fb8d08c887cac4788087ad022562d05855a50ca4a0";
    let encrypt = EncryptMessage::from_slice(&hx(encrypt_hex)).unwrap();
    assert_eq!(
        encrypt.protected.alg().unwrap(),
        Some(Label::Int(iana::AlgorithmA128GCM))
    );
    assert_eq!(encrypt.recipients.len(), 1);
    let rcpt = &encrypt.recipients[0];
    assert_eq!(rcpt.protected.alg().unwrap(), Some(Label::Int(46)));
    assert_eq!(rcpt.protected.kid().unwrap(), Some(&b"bob"[..]));

    let rdctx = rcpt
        .prepare_hpke_cek_decryption(
            &labels,
            Some(46i64.into()),
            None,
            iana::AlgorithmA128GCM,
            None,
            None,
            &[],
        )
        .unwrap();
    assert_eq!(rdctx.enc.len(), 65);
    assert_eq!(rdctx.enc[0], 0x04);
    assert!(rdctx.aad.is_empty());
    assert!(rdctx.psk_id.is_none());
    // Exact deterministic Recipient_structure: ["HPKE Recipient", 1, h'a201182e0443626f62', h'']
    let expected_info = cbor2::to_canonical_vec(&Value::Array(vec![
        Value::Text("HPKE Recipient".into()),
        Value::from(1i64),
        Value::Bytes(hx("a201182e0443626f62")),
        Value::Bytes(Vec::new()),
    ]))
    .unwrap();
    assert_eq!(rdctx.info, expected_info);
}

#[test]
fn hpke_negative_header_placement_state_and_critical_header_checks() {
    let labels = HpkeHeaderLabels::new(DRAFT_HPKE_EK, DRAFT_HPKE_PSK_ID);
    let hpke = ToyHpke::new(DRAFT_HPKE_0, None, None);
    let hpke_ke = ToyHpke::new(DRAFT_HPKE_0_KE, None, None);

    // IV / Partial IV forbidden in Encrypt0 and Recipient.
    let mut with_iv = Encrypt0Message::new(Some(b"x".to_vec()));
    with_iv.unprotected.set_iv(vec![0u8; 12]);
    assert!(with_iv.hpke_encrypt(&hpke, None, None).is_err());

    let mut with_partial_iv = Encrypt0Message::new(Some(b"x".to_vec()));
    with_partial_iv.protected.set_partial_iv(vec![1, 2]);
    assert!(with_partial_iv.hpke_encrypt(&hpke, None, None).is_err());

    // alg in unprotected forbidden.
    let mut alg_unprot = Encrypt0Message::new(Some(b"x".to_vec()));
    alg_unprot.unprotected.set_alg(DRAFT_HPKE_0);
    assert!(alg_unprot.hpke_encrypt(&hpke, None, None).is_err());

    // ek in protected forbidden.
    let mut ek_prot = Encrypt0Message::new(Some(b"x".to_vec()));
    ek_prot.protected.insert(DRAFT_HPKE_EK, vec![1u8; 32]);
    assert!(ek_prot.hpke_encrypt(&hpke, None, None).is_err());

    // psk_id in unprotected forbidden.
    let mut psk_unprot = Encrypt0Message::new(Some(b"x".to_vec()));
    psk_unprot
        .unprotected
        .insert(DRAFT_HPKE_PSK_ID, b"psk".to_vec());
    assert!(psk_unprot.hpke_encrypt(&hpke, None, None).is_err());

    // mode_base rejects pre-set protected psk_id.
    let mut psk_in_base = Encrypt0Message::new(Some(b"x".to_vec()));
    psk_in_base
        .protected
        .insert(DRAFT_HPKE_PSK_ID, b"psk".to_vec());
    assert!(psk_in_base.hpke_encrypt(&hpke, None, None).is_err());

    // mode_psk rejects conflicting pre-set protected psk_id.
    let hpke_psk = ToyHpke::new(DRAFT_HPKE_0, None, Some(b"psk-a"));
    let mut psk_conflict = Encrypt0Message::new(Some(b"x".to_vec()));
    psk_conflict
        .protected
        .insert(DRAFT_HPKE_PSK_ID, b"psk-b".to_vec());
    assert!(psk_conflict.hpke_encrypt(&hpke_psk, None, None).is_err());

    // alg mismatch on encryption rejected.
    let mut alg_conflict = Encrypt0Message::new(Some(b"x".to_vec()));
    alg_conflict.protected.set_alg(DRAFT_HPKE_0_KE);
    assert!(alg_conflict.hpke_encrypt(&hpke, None, None).is_err());

    // Missing plaintext on prepare_hpke_encryption rejected.
    let mut empty_payload = Encrypt0Message::new(None);
    assert!(empty_payload
        .prepare_hpke_encryption(&labels, Some(DRAFT_HPKE_0.into()), None, None, None, None)
        .is_err());

    // Empty enc rejected in set_hpke_ciphertext.
    let mut m = Encrypt0Message::new(Some(b"x".to_vec()));
    m.prepare_hpke_encryption(&labels, Some(DRAFT_HPKE_0.into()), None, None, None, None)
        .unwrap();
    assert!(m
        .set_hpke_ciphertext(&labels, Vec::new(), vec![1, 2, 3], false)
        .is_err());

    // Mutating protected between prepare and set is rejected.
    m.protected.set_alg(DRAFT_HPKE_0_KE);
    assert!(m
        .set_hpke_ciphertext(&labels, vec![1u8; 32], vec![1, 2, 3], false)
        .is_err());

    // Unknown critical header rejected unless declared understood.
    let mut crit_msg = Encrypt0Message::new(Some(b"crit".to_vec()));
    crit_msg.protected.insert("custom-ext", true);
    crit_msg
        .protected
        .set_crit([Label::Text("custom-ext".into())]);
    let crit_wire = crit_msg.hpke_encrypt_and_encode(&hpke, None, None).unwrap();
    assert!(Encrypt0Message::hpke_decrypt_and_decode(&hpke, &crit_wire, None, None).is_err());
    let mut hpke_with_crit = ToyHpke::new(DRAFT_HPKE_0, None, None);
    hpke_with_crit.crit = vec![Label::Text("custom-ext".into())];
    assert!(
        Encrypt0Message::hpke_decrypt_and_decode(&hpke_with_crit, &crit_wire, None, None).is_ok()
    );

    // Recipient: nested recipients are forbidden for HPKE key encryption.
    let mut nested = Recipient::new();
    nested.recipients.push(Recipient::new());
    assert!(nested
        .hpke_encrypt_cek(&hpke_ke, iana::AlgorithmA128GCM, &[0u8; 16], None, None)
        .is_err());

    // Recipient: empty CEK rejected.
    let mut empty_cek = Recipient::new();
    assert!(empty_cek
        .hpke_encrypt_cek(&hpke_ke, iana::AlgorithmA128GCM, &[], None, None)
        .is_err());

    // Recipient: missing or empty ek rejected on decrypt.
    let mut missing_ek = Recipient::new();
    missing_ek.protected.set_alg(DRAFT_HPKE_0_KE);
    missing_ek.ciphertext = Some(vec![0u8; 24]);
    assert!(missing_ek
        .hpke_decrypt_cek(&hpke_ke, iana::AlgorithmA128GCM, None, None)
        .is_err());
    missing_ek
        .unprotected
        .insert(DRAFT_HPKE_EK, Vec::<u8>::new());
    assert!(missing_ek
        .hpke_decrypt_cek(&hpke_ke, iana::AlgorithmA128GCM, None, None)
        .is_err());
}

#[test]
fn hpke_checks_the_configured_kid_and_requires_a_nonempty_psk_id() {
    let bob = ToyHpke::new(DRAFT_HPKE_0, Some(b"bob"), None);
    let alice = ToyHpke::new(DRAFT_HPKE_0, Some(b"alice"), None);
    let mut msg = Encrypt0Message::new(Some(b"message".to_vec()));
    msg.unprotected.set_kid(b"alice".to_vec());
    assert!(msg.hpke_encrypt(&bob, None, None).is_err());
    msg.unprotected.remove(iana::HeaderParameterKid);
    let wire = msg.hpke_encrypt_and_encode(&bob, None, None).unwrap();
    assert!(Encrypt0Message::hpke_decrypt_and_decode(&alice, &wire, None, None).is_err());
    let (wire, ct) = msg
        .hpke_encrypt_detached_and_encode(&bob, None, None)
        .unwrap();
    assert!(
        Encrypt0Message::hpke_decrypt_detached_and_decode(&alice, &wire, &ct, None, None).is_err()
    );

    let bob_ke = ToyHpke::new(DRAFT_HPKE_0_KE, Some(b"bob"), None);
    let alice_ke = ToyHpke::new(DRAFT_HPKE_0_KE, Some(b"alice"), None);
    let mut recipient = Recipient::new();
    recipient
        .hpke_encrypt_cek(&bob_ke, iana::AlgorithmA128GCM, &[1; 16], None, None)
        .unwrap();
    assert!(recipient
        .hpke_decrypt_cek(&alice_ke, iana::AlgorithmA128GCM, None, None)
        .is_err());
    assert!(recipient
        .hpke_encrypt_cek(&alice_ke, iana::AlgorithmA128GCM, &[1; 16], None, None)
        .is_err());

    let empty_psk = ToyHpke::new(DRAFT_HPKE_0, None, Some(b""));
    let mut psk_msg = Encrypt0Message::new(Some(vec![]));
    assert!(psk_msg.hpke_encrypt(&empty_psk, None, None).is_err());
    let mut protected = Header::new();
    protected.insert(DRAFT_HPKE_PSK_ID, Vec::<u8>::new());
    let mut unprotected = Header::new();
    unprotected.insert(DRAFT_HPKE_EK, vec![1]);
    let wire = cbor2::to_vec(&(
        serde_bytes::ByteBuf::from(protected.to_vec().unwrap()),
        unprotected,
        serde_bytes::Bytes::new(&[1]),
    ))
    .unwrap();
    let received = Encrypt0Message::from_slice(&wire).unwrap();
    assert!(received
        .prepare_hpke_decryption(&empty_psk.labels, None, Some(b""), None, None)
        .is_err());
}

#[test]
fn hpke_key_encryption_round_trips_with_an_out_of_band_suite() {
    let mut hpke = ToyHpke::new(DRAFT_HPKE_0_KE, None, None);
    hpke.alg = None;
    hpke.labels = HpkeHeaderLabels::new("application-ek", "application-psk");
    let cek = vec![0x77; 16];
    let content = ToyAeadEncryptor { key: cek.clone() };
    let mut recipient = Recipient::new();
    recipient
        .hpke_encrypt_cek(&hpke, iana::AlgorithmA128GCM, &cek, None, None)
        .unwrap();
    assert_eq!(recipient.alg().unwrap(), None);
    let mut message = EncryptMessage::new(Some(b"payload".to_vec()));
    message.unprotected.set_iv(vec![1; 12]);
    message.recipients.push(recipient);
    let wire = message.encrypt_and_encode(&content, None).unwrap();
    let decoded = EncryptMessage::from_slice(&wire).unwrap();
    let mut received = decoded.recipients.into_iter().next().unwrap();
    assert_eq!(
        received
            .hpke_decrypt_cek(&hpke, iana::AlgorithmA128GCM, None, None)
            .unwrap(),
        cek
    );
    received.unprotected.remove("application-ek");
    received.unprotected.set_kid(b"id".to_vec());
    assert!(received.validate().is_err());
}

#[test]
fn pending_hpke_results_require_the_prepared_headers_and_setter() {
    let labels = HpkeHeaderLabels::new(DRAFT_HPKE_EK, DRAFT_HPKE_PSK_ID);
    let other = HpkeHeaderLabels::new("other-ek", DRAFT_HPKE_PSK_ID);
    let mut msg = Encrypt0Message::new(Some(b"payload".to_vec()));
    msg.prepare_hpke_encryption(
        &labels,
        Some(DRAFT_HPKE_0.into()),
        Some(b"bob"),
        None,
        None,
        None,
    )
    .unwrap();
    assert!(msg.set_ciphertext([1], false).is_err());
    assert!(msg.set_hpke_ciphertext(&other, [2], [3], false).is_err());
    assert!(msg.set_hpke_ciphertext(&labels, [2], [], false).is_err());
    assert!(!msg.unprotected.contains_key(DRAFT_HPKE_EK));
    msg.unprotected.set_kid(b"alice".to_vec());
    assert!(msg.set_hpke_ciphertext(&labels, [2], [3], false).is_err());
    msg.unprotected.set_kid(b"bob".to_vec());
    msg.set_hpke_ciphertext(&labels, [2], [3], false).unwrap();
    assert!(msg.to_vec().is_ok());

    let mut recipient = Recipient::new();
    recipient
        .prepare_hpke_cek_encryption(
            &labels,
            Some(DRAFT_HPKE_0_KE.into()),
            None,
            None,
            iana::AlgorithmA128GCM,
            None,
            None,
        )
        .unwrap();
    assert!(recipient.to_vec().is_err());
    assert!(recipient.set_hpke_encrypted_cek(&other, [2], [3]).is_err());
    assert!(recipient.to_vec().is_err());
    recipient.set_hpke_encrypted_cek(&labels, [2], [3]).unwrap();
    assert!(recipient.to_vec().is_ok());
}

#[test]
fn recipient_missing_alg_rejects_registered_non_hpke_headers() {
    for registered_bstr_label in [
        iana::HeaderAlgorithmParameterSalt,
        iana::HeaderAlgorithmParameterStaticKeyId,
        iana::HeaderAlgorithmParameterPartyUNonce,
        iana::HeaderParameterCounterSignature0,
        iana::HeaderParameterKidContext,
        iana::HeaderParameterX5Chain,
        iana::HeaderParameterCuphNonce,
        iana::HeaderParameterSdClaims,
        iana::HeaderParameterUHeaders,
    ] {
        let mut recipient = Recipient::new();
        recipient
            .unprotected
            .insert(registered_bstr_label, vec![0xAA; 16]);
        recipient.ciphertext = Some(vec![0xBB; 16]);
        assert!(
            recipient.validate().is_err(),
            "missing alg must not be bypassed by registered header {registered_bstr_label}"
        );

        let wire = cbor2::to_vec(&(
            serde_bytes::Bytes::new(&[]),
            &recipient.unprotected,
            serde_bytes::Bytes::new(&[0xBB; 16]),
        ))
        .unwrap();
        assert!(
            Recipient::from_slice(&wire).is_err(),
            "wire decode must reject missing alg with registered header {registered_bstr_label}"
        );
    }
}

#[test]
fn hpke_prepare_errors_preserve_headers_and_aborted_seal_blocks_setters() {
    struct FailingSealer {
        labels: HpkeHeaderLabels,
        return_empty_enc: bool,
    }
    impl HpkeSealer for FailingSealer {
        fn header_labels(&self) -> HpkeHeaderLabels {
            self.labels.clone()
        }
        fn alg(&self) -> Option<Label> {
            Some(DRAFT_HPKE_0.into())
        }
        fn kid(&self) -> Option<&[u8]> {
            Some(b"bob")
        }
        fn seal(&self, _info: &[u8], _aad: &[u8], _plaintext: &[u8]) -> Result<HpkeSealed, Error> {
            if self.return_empty_enc {
                Ok(HpkeSealed {
                    enc: Vec::new(),
                    ciphertext: vec![1, 2, 3],
                })
            } else {
                Err(Error::custom("simulated seal failure"))
            }
        }
    }

    let labels = HpkeHeaderLabels::new(DRAFT_HPKE_EK, DRAFT_HPKE_PSK_ID);

    // Prepare errors must not leave alg or kid behind on protected/unprotected.
    let mut msg = Encrypt0Message::new(Some(b"payload".to_vec()));
    msg.protected.insert(DRAFT_HPKE_PSK_ID, b"wrong".to_vec());
    let before_protected = msg.protected.clone();
    let before_unprotected = msg.unprotected.clone();
    assert!(msg
        .prepare_hpke_encryption(
            &labels,
            Some(DRAFT_HPKE_0.into()),
            Some(b"bob"),
            Some(b"expected"),
            None,
            None,
        )
        .is_err());
    assert_eq!(msg.protected, before_protected);
    assert_eq!(msg.unprotected, before_unprotected);
    assert!(msg
        .prepare_hpke_encryption(
            &labels,
            Some(DRAFT_HPKE_0.into()),
            Some(b"bob"),
            None,
            None,
            None,
        )
        .is_err());
    assert_eq!(msg.protected, before_protected);
    assert_eq!(msg.unprotected, before_unprotected);

    // Invalid crit / bucket collision rolls back newly inserted headers.
    let mut bad_crit = Encrypt0Message::new(Some(b"payload".to_vec()));
    bad_crit.protected.set_crit(["missing-ext"]);
    let before_crit_p = bad_crit.protected.clone();
    let before_crit_u = bad_crit.unprotected.clone();
    assert!(bad_crit
        .prepare_hpke_encryption(
            &labels,
            Some(DRAFT_HPKE_0.into()),
            Some(b"bob"),
            Some(b"psk-1"),
            None,
            None,
        )
        .is_err());
    assert_eq!(bad_crit.protected, before_crit_p);
    assert_eq!(bad_crit.unprotected, before_crit_u);

    // Listing psk_id in crit before prepare_hpke_encryption still works when psk_id is supplied.
    let mut crit_psk = Encrypt0Message::new(Some(b"payload".to_vec()));
    crit_psk.protected.set_crit([DRAFT_HPKE_PSK_ID]);
    assert!(crit_psk
        .prepare_hpke_encryption(
            &labels,
            Some(DRAFT_HPKE_0.into()),
            Some(b"bob"),
            Some(b"psk-1"),
            None,
            None,
        )
        .is_ok());

    // Aborted one-step hpke_encrypt clears stale ek and blocks two-step setters.
    let ok_sealer = ToyHpke::new(DRAFT_HPKE_0, Some(b"bob"), None);
    let mut aborted = Encrypt0Message::new(Some(b"payload".to_vec()));
    aborted.hpke_encrypt(&ok_sealer, None, None).unwrap();
    assert!(aborted.unprotected.contains_key(DRAFT_HPKE_EK));

    for return_empty_enc in [false, true] {
        let failing = FailingSealer {
            labels: labels.clone(),
            return_empty_enc,
        };
        assert!(aborted.hpke_encrypt(&failing, None, None).is_err());
        assert!(!aborted.unprotected.contains_key(DRAFT_HPKE_EK));
        assert!(matches!(aborted.to_vec(), Err(Error::InvalidState(_))));
        assert!(matches!(
            aborted.set_ciphertext([1, 2, 3], false),
            Err(Error::InvalidState(_))
        ));
        assert!(matches!(
            aborted.set_hpke_ciphertext(&labels, [1], [2], false),
            Err(Error::InvalidState(_))
        ));
    }
    // Re-running a valid one-step hpke_encrypt recovers cleanly.
    aborted.hpke_encrypt(&ok_sealer, None, None).unwrap();
    assert!(aborted.to_vec().is_ok());

    // Recipient prepare errors leave headers unchanged, pending_hpke blocks decryption,
    // and direct set_hpke_encrypted_cek binds protected_raw against later mutations.
    let mut recipient = Recipient::new();
    recipient.protected.set_crit(["missing-ext"]);
    let before_rp = recipient.protected.clone();
    let before_ru = recipient.unprotected.clone();
    assert!(recipient
        .prepare_hpke_cek_encryption(
            &labels,
            Some(DRAFT_HPKE_0_KE.into()),
            Some(b"bob"),
            Some(b"psk-1"),
            iana::AlgorithmA128GCM,
            None,
            None,
        )
        .is_err());
    assert_eq!(recipient.protected, before_rp);
    assert_eq!(recipient.unprotected, before_ru);

    let mut pending_rec = Recipient::new();
    pending_rec
        .prepare_hpke_cek_encryption(
            &labels,
            Some(DRAFT_HPKE_0_KE.into()),
            Some(b"bob"),
            None,
            iana::AlgorithmA128GCM,
            None,
            None,
        )
        .unwrap();
    pending_rec.ciphertext = Some(vec![0xAA; 16]);
    pending_rec
        .unprotected
        .insert(DRAFT_HPKE_EK, vec![0xBB; 32]);
    assert!(matches!(
        pending_rec.prepare_hpke_cek_decryption(
            &labels,
            Some(DRAFT_HPKE_0_KE.into()),
            None,
            iana::AlgorithmA128GCM,
            None,
            None,
            &[],
        ),
        Err(Error::InvalidState(_))
    ));

    let mut direct_rec = Recipient::new();
    direct_rec.protected.set_alg(DRAFT_HPKE_0_KE);
    direct_rec
        .set_hpke_encrypted_cek(&labels, vec![0x11; 32], vec![0x22; 16])
        .unwrap();
    assert!(direct_rec.protected_raw().is_some());
    direct_rec.protected.set_kid(b"tampered".to_vec());
    assert!(direct_rec.validate().is_err());
    assert!(direct_rec.to_vec().is_err());
}

#[test]
fn hpke_decryption_rejects_empty_ciphertext_empty_expected_psk_and_mutated_headers_before_kid() {
    let labels = HpkeHeaderLabels::new(DRAFT_HPKE_EK, DRAFT_HPKE_PSK_ID);
    let bob = ToyHpke::new(DRAFT_HPKE_0, Some(b"bob"), Some(b"psk-1"));
    let alice = ToyHpke::new(DRAFT_HPKE_0, Some(b"alice"), Some(b"psk-1"));

    let mut msg = Encrypt0Message::new(Some(b"secret".to_vec()));
    let wire = msg.hpke_encrypt_and_encode(&bob, None, None).unwrap();
    let decoded = Encrypt0Message::from_slice(&wire).unwrap();

    // Empty expected_psk_id is rejected as invalid configuration, not a Verify mismatch.
    let err = decoded
        .prepare_hpke_decryption(&labels, Some(DRAFT_HPKE_0.into()), Some(b""), None, None)
        .unwrap_err();
    assert!(
        format!("{err}").contains("non-empty psk_id"),
        "unexpected error: {err}"
    );

    // Mutated protected header is caught before kid comparison.
    let mut tampered = decoded.clone();
    tampered.protected.insert("extra", 1i64);
    let err = tampered.hpke_decrypt(&alice, None, None).unwrap_err();
    assert!(
        !format!("{err}").contains("kid mismatch"),
        "protected tampering should fail before kid check, got: {err}"
    );

    // Empty embedded HPKE ciphertext is rejected by prepare and decrypt.
    let mut protected = Header::new();
    protected.set_alg(DRAFT_HPKE_0);
    let mut unprotected = Header::new();
    unprotected.insert(DRAFT_HPKE_EK, vec![0x11; 32]);
    let empty_ct_wire = cbor2::to_vec(&(
        serde_bytes::ByteBuf::from(protected.to_vec().unwrap()),
        unprotected,
        serde_bytes::Bytes::new(&[]),
    ))
    .unwrap();
    let mut empty_ct = Encrypt0Message::from_slice(&empty_ct_wire).unwrap();
    assert!(empty_ct
        .prepare_hpke_decryption(&labels, Some(DRAFT_HPKE_0.into()), None, None, None)
        .is_err());
    let base_bob = ToyHpke::new(DRAFT_HPKE_0, None, None);
    assert!(empty_ct.hpke_decrypt(&base_bob, None, None).is_err());

    // Empty detached HPKE ciphertext is also rejected.
    let mut detached_msg = Encrypt0Message::new(Some(b"secret".to_vec()));
    let (detached_wire, _) = detached_msg
        .hpke_encrypt_detached_and_encode(&base_bob, None, None)
        .unwrap();
    assert!(Encrypt0Message::hpke_decrypt_detached_and_decode(
        &base_bob,
        &detached_wire,
        &[],
        None,
        None,
    )
    .is_err());

    // Recipient bucket collision / protected mutation is caught before kid mismatch.
    let bob_ke = ToyHpke::new(DRAFT_HPKE_0_KE, Some(b"bob"), None);
    let alice_ke = ToyHpke::new(DRAFT_HPKE_0_KE, Some(b"alice"), None);
    let mut recipient = Recipient::new();
    recipient
        .hpke_encrypt_cek(&bob_ke, iana::AlgorithmA128GCM, &[0x33; 16], None, None)
        .unwrap();
    recipient.protected.insert("tampered", true);
    let err = recipient
        .hpke_decrypt_cek(&alice_ke, iana::AlgorithmA128GCM, None, None)
        .unwrap_err();
    assert!(
        !format!("{err}").contains("kid mismatch"),
        "recipient protected tampering should fail before kid check, got: {err}"
    );
}

// ============================================================================
// Additive `crypto-aws-lc-rs` ML-DSA Tests (must work even with `crypto-ring`)
// ============================================================================

#[cfg(feature = "crypto-aws-lc-rs")]
#[test]
fn aws_lc_rs_ml_dsa_verifies_rfc9964_appendix_a2_and_round_trips_additively() {
    use cose2::crypto::{RingSigner, RingVerifier};

    for vec in &rfc9964_vectors::RFC9964_COSE_VECTORS {
        let key = Key::from_slice(&hx(vec.key_hex)).unwrap();
        let verifier = RingVerifier::from_cose_key(&key).unwrap();
        let signer = RingSigner::from_cose_key(&key).unwrap();

        // Official RFC 9964 Appendix A.2 signature verifies!
        let decoded = Sign1Message::verify_and_decode(&verifier, &hx(vec.sign1_hex), None).unwrap();
        assert_eq!(
            decoded.payload.as_deref(),
            Some(&b"hello post quantum signatures"[..]),
            "{}",
            vec.name
        );

        // Derived public key matches RFC 9964 raw_public_key.
        assert_eq!(
            signer.public_key().unwrap(),
            hx(vec.raw_public_key_hex),
            "{}",
            vec.name
        );

        // Exported public COSE_Key has no `priv`, preserves `kid`, and verifies fresh signatures.
        let exported = signer.to_cose_key().unwrap();
        assert!(exported.akp_priv().unwrap().is_none());
        assert_eq!(exported.kid().unwrap(), key.kid().unwrap());
        assert_eq!(verifier.to_cose_key().unwrap(), exported);

        let mut msg = Sign1Message::new(Some(b"aws-lc-rs ml-dsa roundtrip".to_vec()));
        let wire = msg.sign_and_encode(&signer, Some(b"aad")).unwrap();
        let reopened = Sign1Message::verify_and_decode(&verifier, &wire, Some(b"aad")).unwrap();
        assert_eq!(
            reopened.payload.as_deref(),
            Some(&b"aws-lc-rs ml-dsa roundtrip"[..]),
            "{}",
            vec.name
        );

        // Debug redaction.
        assert!(format!("{signer:?}").contains("MlDsa"));
    }

    // PKCS#8 import round-trip for ML-DSA-65.
    let kp = aws_lc_rs::signature::PqdsaKeyPair::generate(&aws_lc_rs::signature::ML_DSA_65_SIGNING)
        .unwrap();
    let pkcs8 = kp.to_pkcs8v1().unwrap();
    let signer = RingSigner::ml_dsa_from_pkcs8(
        iana::AlgorithmML_DSA_65,
        pkcs8.as_ref(),
        Some(b"p8".to_vec()),
    )
    .unwrap();
    let verifier = RingVerifier::ml_dsa(
        iana::AlgorithmML_DSA_65,
        signer.public_key().unwrap(),
        Some(b"p8".to_vec()),
    )
    .unwrap();
    let mut msg = Sign1Message::new(Some(b"pkcs8 ml-dsa".to_vec()));
    let wire = msg.sign_and_encode(&signer, None).unwrap();
    assert!(Sign1Message::verify_and_decode(&verifier, &wire, None).is_ok());

    // Negative cases: seed length, mismatched pub/priv (RFC 9964 §7.4), invalid pub key, unsupported alg, key_ops.
    assert!(RingSigner::ml_dsa_from_seed(iana::AlgorithmML_DSA_44, &[0u8; 31], None).is_err());
    assert!(RingSigner::ml_dsa_from_seed(iana::AlgorithmES256, &[0u8; 32], None).is_err());
    assert!(RingVerifier::ml_dsa(iana::AlgorithmML_DSA_44, &[0u8; 100], None).is_err());
    assert!(RingVerifier::ml_dsa(iana::AlgorithmES256, &[0u8; 1312], None).is_err());

    let mut mismatched = Key::from_slice(&hx(rfc9964_vectors::ML_DSA_44_KEY_HEX)).unwrap();
    let mut bad_pub = mismatched.akp_pub().unwrap().unwrap().to_vec();
    bad_pub[0] ^= 0xff;
    mismatched.insert(iana::AKPKeyParameterPub, bad_pub);
    assert!(RingSigner::from_cose_key(&mismatched).is_err());

    let mut verify_only = Key::from_slice(&hx(rfc9964_vectors::ML_DSA_44_KEY_HEX)).unwrap();
    verify_only.set_ops([iana::KeyOperationVerify]);
    assert!(RingSigner::from_cose_key(&verify_only).is_err());
    assert!(RingVerifier::from_cose_key(&verify_only).is_ok());
}

#[cfg(all(feature = "crypto-aws-lc-rs", feature = "crypto-ml-dsa"))]
#[test]
fn cross_backend_interop_between_aws_lc_rs_and_pure_rust_ml_dsa() {
    use cose2::{
        crypto::{RingSigner, RingVerifier},
        ml_dsa::{MlDsaSigner, MlDsaVerifier},
    };

    let seed = [0x42u8; 32];
    for alg in [
        iana::AlgorithmML_DSA_44,
        iana::AlgorithmML_DSA_65,
        iana::AlgorithmML_DSA_87,
    ] {
        let aws_signer =
            RingSigner::ml_dsa_from_seed(alg, &seed, Some(b"interop".to_vec())).unwrap();
        let rust_signer = MlDsaSigner::from_seed(alg, &seed, Some(b"interop".to_vec())).unwrap();

        // Both backends derive the exact same FIPS 204 public key from the same 32-byte seed!
        assert_eq!(aws_signer.public_key().unwrap(), rust_signer.public_key());
        assert_eq!(
            aws_signer.to_cose_key().unwrap(),
            rust_signer.to_cose_key().unwrap()
        );

        let aws_verifier =
            RingVerifier::from_cose_key(&rust_signer.to_cose_key().unwrap()).unwrap();
        let rust_verifier =
            MlDsaVerifier::from_cose_key(&aws_signer.to_cose_key().unwrap()).unwrap();

        // aws-lc-rs signs -> ml-dsa verifies.
        let mut msg1 = Sign1Message::new(Some(b"signed by aws-lc-rs".to_vec()));
        let wire1 = msg1.sign_and_encode(&aws_signer, Some(b"aad")).unwrap();
        let decoded1 =
            Sign1Message::verify_and_decode(&rust_verifier, &wire1, Some(b"aad")).unwrap();
        assert_eq!(
            decoded1.payload.as_deref(),
            Some(&b"signed by aws-lc-rs"[..])
        );

        // ml-dsa hedged signs -> aws-lc-rs verifies.
        let mut msg2 = Sign1Message::new(Some(b"signed by ml-dsa hedged".to_vec()));
        let wire2 = msg2.sign_and_encode(&rust_signer, Some(b"aad")).unwrap();
        let decoded2 =
            Sign1Message::verify_and_decode(&aws_verifier, &wire2, Some(b"aad")).unwrap();
        assert_eq!(
            decoded2.payload.as_deref(),
            Some(&b"signed by ml-dsa hedged"[..])
        );

        // ml-dsa deterministic signs -> aws-lc-rs verifies.
        let det_signer = rust_signer.with_deterministic(true);
        let mut msg3 = Sign1Message::new(Some(b"signed by ml-dsa deterministic".to_vec()));
        let wire3 = msg3.sign_and_encode(&det_signer, Some(b"aad")).unwrap();
        let decoded3 =
            Sign1Message::verify_and_decode(&aws_verifier, &wire3, Some(b"aad")).unwrap();
        assert_eq!(
            decoded3.payload.as_deref(),
            Some(&b"signed by ml-dsa deterministic"[..])
        );
    }
}
