use cbor2::Value;
use cose2::{iana, Error, Label, Sign1Message, Signer, Verifier};
use sd_cwt::{
    aead_encrypted_disclosures_from_unprotected, disclosures_from_unprotected,
    disclosures_from_unprotected_with_limits, issue_from_preissuance,
    issue_from_preissuance_with_limits, redacted_claim_keys_label, redacted_element,
    restore_for_verifier, restore_with_limits, set_aead_encrypted_disclosures, set_disclosures,
    set_sd_aead, set_sd_alg, set_sd_cwt_typ, verify_and_decode_sd_cwt,
    verify_validate_and_restore_sd_cwt, AeadEncryptedDisclosure, Disclosure, ProcessingLimits,
    RedactionHasher, RestoreMode, SdCwtValidationOptions, SdCwtValidator, Sha256RedactionHasher,
    HEADER_CWT_CLAIMS, HEADER_SD_AEAD_ENCRYPTED_CLAIMS, HEADER_SD_CLAIMS, HEADER_TYP,
    TO_BE_REDACTED_TAG,
};

struct Toy;
struct GenericToy;

fn tag(data: &[u8]) -> Vec<u8> {
    let mut output = [0u8; 16];
    for (index, byte) in data.iter().enumerate() {
        output[index % output.len()] ^= byte.wrapping_add(index as u8);
    }
    output.to_vec()
}

impl Signer for Toy {
    fn alg(&self) -> Option<Label> {
        Some(iana::AlgorithmEd25519.into())
    }

    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(tag(data))
    }
}

impl Verifier for Toy {
    fn alg(&self) -> Option<Label> {
        Some(iana::AlgorithmEd25519.into())
    }

    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), Error> {
        if tag(data) == signature {
            Ok(())
        } else {
            Err(Error::verify("signature mismatch"))
        }
    }
}

impl Signer for GenericToy {
    fn alg(&self) -> Option<Label> {
        Some(iana::AlgorithmEdDSA.into())
    }

    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(tag(data))
    }
}

impl Verifier for GenericToy {
    fn alg(&self) -> Option<Label> {
        Some(iana::AlgorithmEdDSA.into())
    }

    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), Error> {
        Toy.verify(data, signature)
    }
}

fn valid_claims() -> Value {
    Value::Map(vec![
        (Value::from(1), Value::from("issuer")),
        (Value::from(2), Value::from("subject")),
        (Value::from(5), Value::from(100)),
        (Value::from(6), Value::from(200)),
        (Value::from(4), Value::from(300)),
        (Value::from(8), Value::Map(vec![])),
    ])
}

fn message(payload: Value) -> Sign1Message {
    let mut message = Sign1Message::new(Some(cbor2::to_vec(&payload).unwrap()));
    set_sd_cwt_typ(&mut message.protected);
    set_sd_alg(&mut message.protected, Sha256RedactionHasher.algorithm());
    message.protected.set_alg(iana::AlgorithmEd25519);
    message
}

fn verified_message(payload: Value) -> Sign1Message {
    let mut message = message(payload);
    let encoded = message.sign_and_encode(&Toy, None).unwrap();
    Sign1Message::verify_and_decode(&Toy, &encoded, None).unwrap()
}

#[test]
fn disclosure_and_message_reject_indefinite_length_cbor() {
    let canonical = Disclosure::element(vec![1u8; 16], "value").unwrap();
    let mut indefinite = canonical.encoded().to_vec();
    indefinite[0] = 0x9f;
    indefinite.push(0xff);
    assert!(Disclosure::from_encoded(indefinite).is_err());

    let mut message = message(valid_claims());
    let mut encoded = message.sign_and_encode(&Toy, None).unwrap();
    assert_eq!(encoded[0], cose2::tag::SIGN1_PREFIX[0]);
    encoded[1] = 0x9f;
    encoded.push(0xff);
    assert!(verify_and_decode_sd_cwt(&Toy, &encoded, None, ProcessingLimits::default()).is_err());
}

#[test]
fn present_empty_disclosure_headers_are_invalid() {
    let mut header = cose2::Header::new();
    header.insert(HEADER_SD_CLAIMS, Value::Array(vec![]));
    assert!(disclosures_from_unprotected(&header).is_err());
    header.insert(HEADER_SD_AEAD_ENCRYPTED_CLAIMS, Value::Array(vec![]));
    assert!(aead_encrypted_disclosures_from_unprotected(&header).is_err());

    let encrypted = AeadEncryptedDisclosure {
        nonce: vec![1u8; 12],
        ciphertext: vec![2u8],
        tag: vec![3u8; 16],
        key_context: None,
    };
    set_aead_encrypted_disclosures(&mut header, &[encrypted.clone(), encrypted]);
    assert!(aead_encrypted_disclosures_from_unprotected(&header).is_err());
}

#[test]
fn disclosure_chain_hits_limit_without_overflowing_stack() {
    let mut value = Value::from("leaf");
    let mut disclosures = Vec::new();
    for index in 0..200u64 {
        let mut salt = [0u8; 16];
        salt[..8].copy_from_slice(&index.to_le_bytes());
        let disclosure = Disclosure::element(salt.to_vec(), Value::Array(vec![value])).unwrap();
        value = redacted_element(disclosure.redacted_hash(&Sha256RedactionHasher));
        disclosures.push(disclosure);
    }
    let error = restore_for_verifier(
        Value::Array(vec![value]),
        disclosures,
        &Sha256RedactionHasher,
    )
    .unwrap_err();
    assert!(matches!(error, Error::LimitExceeded { .. }));
}

#[test]
fn validator_accepts_valid_structure_and_rejects_generic_algorithm() {
    let validator = SdCwtValidator::default();
    let valid = verified_message(valid_claims());
    let report = validator
        .validate_and_restore(&valid, RestoreMode::Holder)
        .unwrap();
    assert_eq!(report.value, valid_claims());

    let mut generic = message(valid_claims());
    generic.protected.set_alg(iana::AlgorithmEdDSA);
    let encoded = generic.sign_and_encode(&GenericToy, None).unwrap();
    let generic = Sign1Message::verify_and_decode(&GenericToy, &encoded, None).unwrap();
    let error = validator
        .validate_and_restore(&generic, RestoreMode::Holder)
        .unwrap_err();
    assert!(error.to_string().contains("fully specified"));
}

#[test]
fn validator_rejects_never_redacted_claim_and_bad_dates() {
    let disclosure = Disclosure::claim(vec![9u8; 16], 1, "hidden issuer").unwrap();
    let hash = disclosure.redacted_hash(&Sha256RedactionHasher);
    let Value::Map(mut entries) = valid_claims() else {
        unreachable!();
    };
    entries.push((
        redacted_claim_keys_label(),
        Value::Array(vec![Value::Bytes(hash)]),
    ));
    let mut issued_message = message(Value::Map(entries));
    set_disclosures(&mut issued_message.unprotected, &[disclosure]);
    let encoded = issued_message.sign_and_encode(&Toy, None).unwrap();
    let issued_message = Sign1Message::verify_and_decode(&Toy, &encoded, None).unwrap();
    assert!(SdCwtValidator::default()
        .validate_and_restore(&issued_message, RestoreMode::Holder)
        .is_err());

    let Value::Map(mut dates) = valid_claims() else {
        unreachable!();
    };
    for (key, value) in &mut dates {
        if *key == Value::from(5) {
            *value = Value::from(400);
        }
    }
    assert!(SdCwtValidator::new(SdCwtValidationOptions::default())
        .validate_and_restore(&verified_message(Value::Map(dates)), RestoreMode::Holder)
        .is_err());
}

#[test]
fn issued_maps_reject_non_label_keys_and_reserved_tags() {
    let invalid_key = Value::Map(vec![(Value::Bool(false), Value::from("value"))]);
    assert!(restore_for_verifier(invalid_key, [], &Sha256RedactionHasher).is_err());

    let reserved_tag = Value::Map(vec![(
        Value::from("value"),
        Value::Tag(58, Box::new(Value::from("invalid"))),
    )]);
    assert!(restore_for_verifier(reserved_tag, [], &Sha256RedactionHasher).is_err());
}

#[test]
fn protected_cwt_claims_are_restored_and_cross_checked() {
    let disclosure = Disclosure::claim(vec![10u8; 16], "department", "engineering").unwrap();
    let header_claims = Value::Map(vec![(
        redacted_claim_keys_label(),
        Value::Array(vec![Value::Bytes(
            disclosure.redacted_hash(&Sha256RedactionHasher),
        )]),
    )]);
    let mut issued_message = message(valid_claims());
    issued_message
        .protected
        .insert(HEADER_CWT_CLAIMS, header_claims);
    set_disclosures(&mut issued_message.unprotected, &[disclosure]);
    let encoded = issued_message.sign_and_encode(&Toy, None).unwrap();
    let decoded = Sign1Message::verify_and_decode(&Toy, &encoded, None).unwrap();
    let report = SdCwtValidator::default()
        .validate_and_restore(&decoded, RestoreMode::Holder)
        .unwrap();
    let Some(Value::Map(restored)) = report.protected_claims else {
        panic!("expected restored CWT_Claims header");
    };
    assert!(restored.contains(&(Value::from("department"), Value::from("engineering"))));

    let mut mismatch = message(valid_claims());
    mismatch.protected.insert(
        HEADER_CWT_CLAIMS,
        Value::Map(vec![(Value::from(1), Value::from("different issuer"))]),
    );
    let encoded = mismatch.sign_and_encode(&Toy, None).unwrap();
    let decoded = Sign1Message::verify_and_decode(&Toy, &encoded, None).unwrap();
    assert!(SdCwtValidator::default()
        .validate_and_restore(&decoded, RestoreMode::Holder)
        .unwrap_err()
        .to_string()
        .contains("disagree"));
}

#[test]
fn profile_content_type_and_sd_critical_headers_are_processed() {
    let mut message = message(valid_claims());
    message
        .protected
        .insert(HEADER_TYP, "application/example+sd-cwt");
    message
        .protected
        .insert(HEADER_CWT_CLAIMS, Value::Map(vec![]));
    message
        .protected
        .set_crit([HEADER_TYP, sd_cwt::HEADER_SD_ALG, HEADER_CWT_CLAIMS]);
    let encoded = message.sign_and_encode(&Toy, None).unwrap();

    assert!(Sign1Message::verify_and_decode(&Toy, &encoded, None).is_err());
    assert!(verify_validate_and_restore_sd_cwt(
        &Toy,
        &encoded,
        None,
        RestoreMode::Holder,
        SdCwtValidationOptions::default(),
    )
    .is_ok());
}

#[test]
fn validator_rejects_wrong_algorithm_unsafe_headers_and_weak_aead() {
    for alg in [iana::AlgorithmA128GCM, iana::AlgorithmHSS_LMS] {
        let mut msg = message(valid_claims());
        msg.protected.set_alg(alg);
        msg.set_signature(vec![0u8; 16]).unwrap();
        let decoded = Sign1Message::from_slice(&msg.to_vec().unwrap()).unwrap();
        assert!(SdCwtValidator::default()
            .validate_and_restore(&decoded, RestoreMode::Holder)
            .is_err());
    }

    let mut unsafe_header = message(valid_claims());
    unsafe_header.protected.insert(
        99,
        Value::Map(vec![(Value::Bool(false), Value::from("invalid key"))]),
    );
    let encoded = unsafe_header.sign_and_encode(&Toy, None).unwrap();
    let decoded = Sign1Message::verify_and_decode(&Toy, &encoded, None).unwrap();
    assert!(SdCwtValidator::default()
        .validate_and_restore(&decoded, RestoreMode::Holder)
        .is_err());

    let mut weak_aead = message(valid_claims());
    set_sd_aead(&mut weak_aead.protected, 5);
    let encoded = weak_aead.sign_and_encode(&Toy, None).unwrap();
    let decoded = Sign1Message::verify_and_decode(&Toy, &encoded, None).unwrap();
    assert!(SdCwtValidator::default()
        .validate_and_restore(&decoded, RestoreMode::Holder)
        .is_err());

    let mut short_aegis_x_tag = message(valid_claims());
    set_sd_aead(&mut short_aegis_x_tag.protected, 34);
    set_aead_encrypted_disclosures(
        &mut short_aegis_x_tag.unprotected,
        &[AeadEncryptedDisclosure {
            nonce: vec![1u8; 16],
            ciphertext: vec![2u8],
            tag: vec![3u8; 16],
            key_context: None,
        }],
    );
    let encoded = short_aegis_x_tag.sign_and_encode(&Toy, None).unwrap();
    let decoded = Sign1Message::verify_and_decode(&Toy, &encoded, None).unwrap();
    assert!(SdCwtValidator::default()
        .validate_and_restore(&decoded, RestoreMode::Holder)
        .unwrap_err()
        .to_string()
        .contains("expected 32 bytes"));
}

#[test]
fn validator_enforces_algorithm_aead_nonce_and_tag_sizes() {
    let build = |algorithm: Option<u16>, nonce_size: usize, tag_size: usize| {
        let mut message = message(valid_claims());
        if let Some(algorithm) = algorithm {
            set_sd_aead(&mut message.protected, algorithm);
        }
        set_aead_encrypted_disclosures(
            &mut message.unprotected,
            &[AeadEncryptedDisclosure {
                nonce: vec![1u8; nonce_size],
                ciphertext: vec![2u8],
                tag: vec![3u8; tag_size],
                key_context: None,
            }],
        );
        let encoded = message.sign_and_encode(&Toy, None).unwrap();
        Sign1Message::verify_and_decode(&Toy, &encoded, None).unwrap()
    };

    let validator = SdCwtValidator::default();
    let bad_nonce = build(None, 1, 16);
    assert!(validator
        .validate_and_restore(&bad_nonce, RestoreMode::Holder)
        .unwrap_err()
        .to_string()
        .contains("expected 12"));

    let bad_tag = build(None, 12, 32);
    assert!(validator
        .validate_and_restore(&bad_tag, RestoreMode::Holder)
        .unwrap_err()
        .to_string()
        .contains("expected 16 bytes"));

    let profile = SdCwtValidator::new(SdCwtValidationOptions {
        aead_nonce_size: Some(24),
        ..SdCwtValidationOptions::default()
    });
    assert!(profile
        .validate_and_restore(&build(None, 12, 16), RestoreMode::Holder)
        .unwrap_err()
        .to_string()
        .contains("does not satisfy the profile"));

    for (algorithm, nonce_size, tag_size) in [
        (1, 12, 16),
        (2, 12, 16),
        (15, 1, 16),
        (16, 1, 16),
        (17, 1, 16),
        (20, 1, 16),
        (23, 1, 16),
        (26, 1, 16),
        (29, 12, 16),
        (30, 12, 16),
        (31, 12, 16),
        (32, 16, 16),
        (33, 32, 32),
        (34, 16, 32),
        (35, 16, 32),
        (36, 32, 32),
        (37, 32, 32),
        (38, 24, 16),
        (39, 24, 16),
    ] {
        let message = build(Some(algorithm), nonce_size, tag_size);
        validator
            .validate_and_restore(&message, RestoreMode::Holder)
            .unwrap();
    }
}

#[test]
fn salts_are_unique_and_disclosure_item_budget_is_aggregate() {
    let first = Disclosure::claim(vec![7u8; 16], "a", 1).unwrap();
    let second = Disclosure::element(vec![7u8; 16], 2).unwrap();
    let mut header = cose2::Header::new();
    set_disclosures(&mut header, &[first, second]);
    assert!(disclosures_from_unprotected(&header).is_err());

    let preissued = Value::Map(vec![
        (
            Value::Tag(TO_BE_REDACTED_TAG, Box::new(Value::from("a"))),
            Value::from(1),
        ),
        (
            Value::Tag(TO_BE_REDACTED_TAG, Box::new(Value::from("b"))),
            Value::from(2),
        ),
    ]);
    let mut repeated_salt = || [9u8; 16];
    assert!(issue_from_preissuance(
        preissued.clone(),
        &mut repeated_salt,
        &Sha256RedactionHasher
    )
    .is_err());

    struct CollisionHasher;
    impl RedactionHasher for CollisionHasher {
        fn algorithm(&self) -> i64 {
            iana::AlgorithmSHA_256
        }

        fn digest(&self, _data: &[u8]) -> Vec<u8> {
            vec![0u8; 32]
        }
    }
    let mut counter = 0u8;
    let mut unique_salts = move || {
        counter += 1;
        [counter; 16]
    };
    assert!(issue_from_preissuance(preissued, &mut unique_salts, &CollisionHasher).is_err());

    let mut header = cose2::Header::new();
    let disclosures = [
        Disclosure::element(vec![1u8; 16], 1).unwrap(),
        Disclosure::element(vec![2u8; 16], 2).unwrap(),
    ];
    set_disclosures(&mut header, &disclosures);
    let limits = ProcessingLimits {
        max_items: 8,
        ..ProcessingLimits::default()
    };
    assert!(disclosures_from_unprotected_with_limits(&header, limits).is_err());
    let limits = ProcessingLimits {
        max_items: 9,
        ..limits
    };
    assert_eq!(
        disclosures_from_unprotected_with_limits(&header, limits)
            .unwrap()
            .len(),
        2
    );
}

fn validate_message(
    mut message: Sign1Message,
    mode: RestoreMode,
) -> Result<sd_cwt::RestoreReport, Error> {
    let encoded = message.sign_and_encode(&Toy, None)?;
    verify_validate_and_restore_sd_cwt(
        &Toy,
        &encoded,
        None,
        mode,
        SdCwtValidationOptions::default(),
    )
    .map(|(_, report)| report)
}

#[test]
fn registered_claim_redaction_rules_apply_only_to_claims_roots() {
    for in_header in [false, true] {
        let keys = [1, 3, 4, 5, 6, 7, 8, 39];
        let nested = Value::Map(
            keys.iter()
                .map(|key| {
                    (
                        Value::Tag(TO_BE_REDACTED_TAG, Box::new(Value::from(*key))),
                        Value::from("local field"),
                    )
                })
                .collect(),
        );
        let preissued = Value::Map(vec![(Value::from("profile"), nested)]);
        let mut next_salt = 0u8;
        let issued = issue_from_preissuance(
            preissued,
            &mut || {
                next_salt += 1;
                [next_salt; 16]
            },
            &Sha256RedactionHasher,
        )
        .unwrap();
        let mut msg = message(valid_claims());
        if in_header {
            msg.protected.insert(HEADER_CWT_CLAIMS, issued.value);
        } else {
            let Value::Map(mut claims) = valid_claims() else {
                unreachable!()
            };
            let Value::Map(nested) = issued.value else {
                unreachable!()
            };
            claims.extend(nested);
            msg.payload = Some(cbor2::to_vec(&Value::Map(claims)).unwrap());
        }
        set_disclosures(&mut msg.unprotected, issued.disclosures.as_slice());
        for mode in [RestoreMode::Holder, RestoreMode::Verifier] {
            assert_eq!(
                validate_message(msg.clone(), mode).unwrap().disclosed,
                keys.len()
            );
        }

        // exp is optional, but a disclosed root exp must still be rejected.
        let exp = Disclosure::claim(vec![20; 16], 4, 300).unwrap();
        let redactions = Value::Map(vec![(
            redacted_claim_keys_label(),
            Value::Array(vec![Value::Bytes(
                exp.redacted_hash(&Sha256RedactionHasher),
            )]),
        )]);
        let mut msg = message(valid_claims());
        if in_header {
            msg.protected.insert(HEADER_CWT_CLAIMS, redactions);
        } else {
            let Value::Map(mut claims) = valid_claims() else {
                unreachable!()
            };
            claims.retain(|(key, _)| *key != Value::from(4));
            let Value::Map(redactions) = redactions else {
                unreachable!()
            };
            claims.extend(redactions);
            msg.payload = Some(cbor2::to_vec(&Value::Map(claims)).unwrap());
        }
        set_disclosures(&mut msg.unprotected, &[exp]);
        for mode in [RestoreMode::Holder, RestoreMode::Verifier] {
            assert!(validate_message(msg.clone(), mode)
                .unwrap_err()
                .to_string()
                .contains("claim 4 must not be redacted"));
        }
    }
}

fn profile_message(
    payload_profile: Value,
    header_profile: Value,
    disclosures: &[Disclosure],
) -> Sign1Message {
    let Value::Map(mut claims) = valid_claims() else {
        unreachable!()
    };
    claims.push((Value::from("profile"), payload_profile));
    let mut msg = message(Value::Map(claims));
    msg.protected.insert(
        HEADER_CWT_CLAIMS,
        Value::Map(vec![(Value::from("profile"), header_profile)]),
    );
    set_disclosures(&mut msg.unprotected, disclosures);
    msg
}

fn hidden_claim(disclosure: &Disclosure) -> Value {
    Value::Map(vec![(
        redacted_claim_keys_label(),
        Value::Array(vec![Value::Bytes(
            disclosure.redacted_hash(&Sha256RedactionHasher),
        )]),
    )])
}

#[test]
fn verifier_requires_a_subject_when_no_root_claim_remains_hidden() {
    let Value::Map(mut claims) = valid_claims() else {
        unreachable!()
    };
    claims.retain(|(key, _)| *key != Value::from(iana::CWTClaimSub));
    for disclosure in [
        Disclosure::claim(vec![1; 16], "name", "Alice").unwrap(),
        Disclosure::decoy(vec![2; 16]).unwrap(),
        Disclosure::claim(vec![3; 16], iana::CWTClaimSub, "subject").unwrap(),
    ] {
        for in_header in [false, true] {
            let markers = hidden_claim(&disclosure);
            let mut msg = message(Value::Map(claims.clone()));
            if in_header {
                msg.protected.insert(HEADER_CWT_CLAIMS, markers);
            } else if let Value::Map(mut root) = markers {
                root.extend_from_slice(&claims);
                msg.payload = Some(cbor2::to_vec(&Value::Map(root)).unwrap());
            }
            validate_message(msg.clone(), RestoreMode::Verifier).unwrap();
            set_disclosures(&mut msg.unprotected, std::slice::from_ref(&disclosure));
            let is_subject = matches!(disclosure.kind(), sd_cwt::DisclosureKind::Claim { key, .. } if key == &Label::Int(iana::CWTClaimSub));
            for mode in [RestoreMode::Holder, RestoreMode::Verifier] {
                assert_eq!(validate_message(msg.clone(), mode).is_ok(), is_subject);
            }
        }
    }
}

#[test]
fn confirmation_key_contents_must_stay_visible() {
    let marker = Value::Tag(TO_BE_REDACTED_TAG, Box::new(Value::from("key")));
    let cnf = Value::from(iana::CWTClaimCnf);
    let malformed = Value::Map(vec![(cnf.clone(), Value::Null)]);
    assert!(matches!(
        issue_from_preissuance(malformed, &mut counting_salts(), &Sha256RedactionHasher),
        Err(Error::UnexpectedType(_))
    ));
    let preissued = Value::Map(vec![(
        cnf.clone(),
        Value::Map(vec![(marker, Value::from(1))]),
    )]);
    assert!(
        issue_from_preissuance(preissued, &mut counting_salts(), &Sha256RedactionHasher).is_err()
    );

    let disclosure = Disclosure::claim(vec![1; 16], "key", 1).unwrap();
    let Value::Map(mut claims) = valid_claims() else {
        unreachable!()
    };
    claims.retain(|(key, _)| key != &cnf);
    for in_header in [false, true] {
        let mut msg = message(Value::Map(claims.clone()));
        let nested = (cnf.clone(), hidden_claim(&disclosure));
        if in_header {
            msg.protected
                .insert(HEADER_CWT_CLAIMS, Value::Map(vec![nested]));
        } else {
            let mut payload = claims.clone();
            payload.push(nested);
            msg.payload = Some(cbor2::to_vec(&Value::Map(payload)).unwrap());
        }
        set_disclosures(&mut msg.unprotected, std::slice::from_ref(&disclosure));
        assert!(validate_message(msg, RestoreMode::Holder).is_err());
    }
}

#[test]
fn disclosure_bounds_cover_headers_and_reassembled_maps() {
    let a = Disclosure::claim(vec![1; 16], "a", 1).unwrap();
    let b = Disclosure::claim(vec![2; 16], "b", 2).unwrap();
    let markers = Value::Array(vec![
        a.redacted_hash(&Sha256RedactionHasher).into(),
        b.redacted_hash(&Sha256RedactionHasher).into(),
    ]);
    let issued = Value::Map(vec![
        (Value::from("visible"), Value::Null),
        (redacted_claim_keys_label(), markers),
    ]);
    let limits = ProcessingLimits {
        max_container_entries: 2,
        ..Default::default()
    };
    assert!(matches!(
        restore_with_limits(
            issued,
            [a.clone(), b.clone()],
            &Sha256RedactionHasher,
            RestoreMode::Holder,
            limits
        ),
        Err(Error::LimitExceeded { .. })
    ));
    assert!(matches!(
        Disclosure::from_encoded_with_limits(a.encoded(), limits),
        Err(Error::LimitExceeded { .. })
    ));

    let mut msg = message(valid_claims());
    let Value::Map(mut claims) = valid_claims() else {
        unreachable!()
    };
    let Value::Map(hidden) = hidden_claim(&a) else {
        unreachable!()
    };
    claims.extend(hidden);
    msg.payload = Some(cbor2::to_vec(&Value::Map(claims)).unwrap());
    set_disclosures(&mut msg.unprotected, std::slice::from_ref(&a));
    let encrypted = AeadEncryptedDisclosure {
        nonce: vec![1; 12],
        ciphertext: vec![2; 1],
        tag: vec![3; 16],
        key_context: None,
    };
    set_aead_encrypted_disclosures(&mut msg.unprotected, &[encrypted]);
    let encoded = msg.sign_and_encode(&Toy, None).unwrap();
    for limits in [
        ProcessingLimits {
            max_disclosures: 1,
            ..Default::default()
        },
        ProcessingLimits {
            max_disclosure_bytes: a.encoded().len() + 28,
            ..Default::default()
        },
    ] {
        let options = SdCwtValidationOptions {
            limits,
            ..Default::default()
        };
        assert!(matches!(
            verify_validate_and_restore_sd_cwt(
                &Toy,
                &encoded,
                None,
                RestoreMode::Verifier,
                options
            ),
            Err(Error::LimitExceeded { .. })
        ));
    }
    let limits = ProcessingLimits {
        max_disclosures: 2,
        max_disclosure_bytes: a.encoded().len() + 29,
        ..Default::default()
    };
    let opts = SdCwtValidationOptions {
        limits,
        ..Default::default()
    };
    verify_validate_and_restore_sd_cwt(&Toy, &encoded, None, RestoreMode::Verifier, opts).unwrap();
}

#[test]
fn declared_hash_algorithm_and_unmatched_hash_lengths_are_checked() {
    let mut msg = message(valid_claims());
    set_sd_alg(&mut msg.protected, iana::AlgorithmSHA_512);
    msg.sign(&Toy, None).unwrap();
    assert!(matches!(
        sd_cwt::restore_payload_with_disclosures(
            &msg,
            [],
            &Sha256RedactionHasher,
            RestoreMode::Verifier
        ),
        Err(Error::AlgorithmMismatch { .. })
    ));
    for value in [
        Value::Map(vec![(
            redacted_claim_keys_label(),
            Value::Array(vec![Value::Bytes(vec![1])]),
        )]),
        Value::Array(vec![redacted_element(vec![1])]),
    ] {
        assert!(restore_for_verifier(value, [], &Sha256RedactionHasher).is_err());
    }
}

#[test]
fn matching_claims_are_compared_after_nested_disclosures_are_restored() {
    let first = Disclosure::claim(vec![31; 16], "name", "Alice").unwrap();
    let second = Disclosure::claim(vec![32; 16], "name", "Alice").unwrap();
    let plain = Value::Map(vec![(Value::from("name"), Value::from("Alice"))]);
    for mode in [RestoreMode::Holder, RestoreMode::Verifier] {
        for reverse in [false, true] {
            let (payload, header) = if reverse {
                (plain.clone(), hidden_claim(&first))
            } else {
                (hidden_claim(&first), plain.clone())
            };
            validate_message(
                profile_message(payload, header, std::slice::from_ref(&first)),
                mode,
            )
            .unwrap();
        }
        validate_message(
            profile_message(
                hidden_claim(&first),
                hidden_claim(&second),
                &[first.clone(), second.clone()],
            ),
            mode,
        )
        .unwrap();
        let conflict = Value::Map(vec![(Value::from("name"), Value::from("Bob"))]);
        assert!(validate_message(
            profile_message(hidden_claim(&first), conflict, std::slice::from_ref(&first)),
            mode
        )
        .unwrap_err()
        .to_string()
        .contains("disagree"));
    }
}

#[test]
fn partial_duplicate_claims_keep_unknown_fields_until_comparison() {
    let name = Disclosure::claim(vec![41; 16], "name", "Alice").unwrap();
    let age = Disclosure::claim(vec![42; 16], "age", 30).unwrap();
    let Value::Map(mut left) = hidden_claim(&name) else {
        unreachable!()
    };
    // One unmatched hash can conceal at most one additional key.
    let two_keys = Value::Map(vec![
        (Value::from("x"), 1.into()),
        (Value::from("y"), 2.into()),
    ]);
    for (a, b) in [
        (hidden_claim(&name), two_keys.clone()),
        (two_keys, hidden_claim(&name)),
    ] {
        assert!(validate_message(profile_message(a, b, &[]), RestoreMode::Verifier).is_err());
    }
    left.push((Value::from("age"), Value::from(30)));
    let Value::Map(mut right) = hidden_claim(&age) else {
        unreachable!()
    };
    right.push((Value::from("name"), Value::from("Alice")));
    let report = validate_message(
        profile_message(Value::Map(left.clone()), Value::Map(right.clone()), &[]),
        RestoreMode::Verifier,
    )
    .unwrap();
    assert_eq!(report.removed_redactions, 2);
    let Value::Map(mut expected_payload) = valid_claims() else {
        unreachable!()
    };
    expected_payload.push((
        Value::from("profile"),
        Value::Map(vec![(Value::from("age"), Value::from(30))]),
    ));
    assert_eq!(report.value, Value::Map(expected_payload));
    assert_eq!(
        report.protected_claims,
        Some(Value::Map(vec![(
            Value::from("profile"),
            Value::Map(vec![(Value::from("name"), Value::from("Alice"))]),
        )]))
    );

    right.push((Value::from("age"), Value::from(31)));
    assert!(validate_message(
        profile_message(Value::Map(left), Value::Map(right), &[]),
        RestoreMode::Verifier
    )
    .unwrap_err()
    .to_string()
    .contains("disagree"));
    // An absent field in a fully disclosed map cannot hide a known extra key.
    assert!(validate_message(
        profile_message(hidden_claim(&name), Value::Map(vec![]), &[name]),
        RestoreMode::Verifier
    )
    .is_err());
}

#[test]
fn duplicate_array_claims_support_disclosures_and_detect_visible_conflicts() {
    let item = Disclosure::element(vec![51; 16], "Alice").unwrap();
    let hidden = Value::Array(vec![
        redacted_element(item.redacted_hash(&Sha256RedactionHasher)),
        Value::from("tail"),
    ]);
    let plain = Value::Array(vec![Value::from("Alice"), Value::from("tail")]);
    let hidden_slot = redacted_element(item.redacted_hash(&Sha256RedactionHasher));
    let middle = Value::Array(vec![
        redacted_element(vec![0xa5; 32]),
        Value::from("middle"),
        hidden_slot,
    ]);
    let full = Value::Array(vec!["start".into(), "different".into(), "end".into()]);
    for full in [full, Value::Array(vec!["start".into(), "end".into()])] {
        for (a, b) in [(middle.clone(), full.clone()), (full, middle.clone())] {
            assert!(validate_message(profile_message(a, b, &[]), RestoreMode::Verifier).is_err());
        }
    }
    let with_decoy = Value::Array(vec!["start".into(), "middle".into()]);
    validate_message(
        profile_message(middle, with_decoy, &[]),
        RestoreMode::Verifier,
    )
    .unwrap();
    for disclosures in [vec![], vec![item.clone()]] {
        let report = validate_message(
            profile_message(hidden.clone(), plain.clone(), &disclosures),
            RestoreMode::Verifier,
        )
        .unwrap();
        assert_eq!(
            report.removed_redactions,
            usize::from(disclosures.is_empty())
        );
    }
    let conflict = Value::Array(vec![Value::from("Alice"), Value::from("wrong tail")]);
    assert!(validate_message(
        profile_message(hidden, conflict, &[]),
        RestoreMode::Verifier
    )
    .is_err());
    assert!(validate_message(
        profile_message(plain, Value::Array(vec![]), &[]),
        RestoreMode::Verifier
    )
    .is_err());
}

#[test]
fn duplicate_partial_arrays_must_have_a_common_disclosure_order() {
    let hidden = |id| redacted_element(vec![id; 32]);
    let pattern = |s: &str, id| {
        Value::Array(vec![
            hidden(id),
            s.into(),
            s.into(),
            s.into(),
            hidden(id + 1),
        ])
    };
    let red = pattern("red", 1);
    let blue = pattern("blue", 3);
    for (a, b) in [(red.clone(), blue.clone()), (blue, red)] {
        let error =
            validate_message(profile_message(a, b, &[]), RestoreMode::Verifier).unwrap_err();
        assert!(error.to_string().contains("disagree"));
    }
    let left = Value::Array(vec![hidden(1), "a".into(), "b".into(), hidden(2)]);
    let right = Value::Array(vec!["x".into(), hidden(3), "b".into(), hidden(4)]);
    validate_message(profile_message(left, right, &[]), RestoreMode::Verifier).unwrap();

    // One hidden slot cannot supply both leading values.
    let partial = Value::Array(vec![
        hidden(1),
        "a".into(),
        hidden(2),
        "b".into(),
        hidden(3),
    ]);
    let full = Value::Array(vec!["x".into(), "y".into(), "a".into(), "b".into()]);
    assert!(validate_message(profile_message(partial, full, &[]), RestoreMode::Verifier).is_err());
}

#[test]
fn partial_array_alignment_obeys_the_validation_work_budget() {
    let partial = |id: u8| {
        Value::Array(
            (0u8..17)
                .map(|n| {
                    if n % 2 == 0 {
                        redacted_element(vec![id + n; 32])
                    } else {
                        Value::from(n)
                    }
                })
                .collect(),
        )
    };
    let mut msg = profile_message(partial(1), partial(30), &[]);
    let encoded = msg.sign_and_encode(&Toy, None).unwrap();
    for (max_items, should_pass) in [(150, false), (1_000, true)] {
        let options = SdCwtValidationOptions {
            limits: ProcessingLimits {
                max_items,
                ..Default::default()
            },
            ..Default::default()
        };
        let result = verify_validate_and_restore_sd_cwt(
            &Toy,
            &encoded,
            None,
            RestoreMode::Verifier,
            options,
        );
        if should_pass {
            result.unwrap();
        } else {
            assert!(matches!(
                result,
                Err(Error::LimitExceeded { limit: 150, .. })
            ));
        }
    }
}

#[test]
fn strict_sd_decoding_checks_the_embedded_protected_encoding_and_limits() {
    let mut protected = cose2::Header::new();
    protected.set_alg(iana::AlgorithmEd25519);
    set_sd_cwt_typ(&mut protected);
    let mut raw = protected.to_vec().unwrap();
    raw[0] = 0xbf;
    raw.push(0xff);
    let payload = cbor2::to_vec(&valid_claims()).unwrap();
    let wire = |raw: &[u8]| {
        let signature = Toy
            .sign(&Sign1Message::to_be_signed(raw, b"", &payload).unwrap())
            .unwrap();
        cbor2::to_vec(&Value::Array(vec![
            Value::Bytes(raw.to_vec()),
            Value::Map(vec![]),
            Value::Bytes(payload.clone()),
            Value::Bytes(signature),
        ]))
        .unwrap()
    };
    let encoded = wire(&raw);
    let decoded = Sign1Message::verify_and_decode(&Toy, &encoded, None).unwrap();
    assert!(verify_and_decode_sd_cwt(&Toy, &encoded, None, ProcessingLimits::default()).is_err());
    assert!(sd_cwt::restore_payload_from_message(&decoded, RestoreMode::Holder).is_err());
    assert!(SdCwtValidator::default()
        .validate_and_restore(&decoded, RestoreMode::Holder)
        .is_err());

    // Definite but nonpreferred encodings remain valid and byte-preserved.
    let nonpreferred = [0xa2, 0x18, 0x01, 0x32, 0x10, 0x19, 0x01, 0x25];
    let decoded = verify_and_decode_sd_cwt(
        &Toy,
        &wire(&nonpreferred),
        None,
        ProcessingLimits::default(),
    )
    .unwrap();
    assert_eq!(decoded.protected_raw(), nonpreferred);

    // Rechecking a verified nonpreferred header must honor the higher depth
    // allowed when decoding it, while still detecting subsequent mutations.
    let mut deep = nonpreferred.to_vec();
    deep[0] = 0xa3;
    deep.extend_from_slice(&[0x18, 99]);
    deep.extend(std::iter::repeat_n(0x81, 130));
    deep.push(0);
    let limits = ProcessingLimits {
        max_depth: 140,
        ..Default::default()
    };
    let mut decoded = verify_and_decode_sd_cwt(&Toy, &wire(&deep), None, limits).unwrap();
    assert_eq!(decoded.protected_raw(), deep);
    assert_eq!(decoded.to_untagged_vec().unwrap(), wire(&deep));
    decoded.protected.remove(99);
    assert!(matches!(
        decoded.validate_headers(),
        Err(Error::InvalidState(_))
    ));

    // The outer array has five items; the embedded header has more.
    protected.insert(99, Value::Array(vec![Value::from(0); 8]));
    let limits = ProcessingLimits {
        max_items: 8,
        ..Default::default()
    };
    assert!(matches!(
        verify_and_decode_sd_cwt(&Toy, &wire(&protected.to_vec().unwrap()), None, limits),
        Err(Error::LimitExceeded { .. })
    ));
}

#[test]
fn disclosure_allows_an_empty_container_at_the_depth_limit() {
    let limits = ProcessingLimits {
        max_depth: 1,
        ..Default::default()
    };
    let empty = Disclosure::element([1; 16], Value::Array(vec![])).unwrap();
    Disclosure::from_encoded_with_limits(empty.encoded(), limits).unwrap();
    let nested = Disclosure::element([1; 16], Value::Array(vec![Value::Null])).unwrap();
    assert!(Disclosure::from_encoded_with_limits(nested.encoded(), limits).is_err());
}

#[test]
fn issuance_and_restoration_share_text_key_limits() {
    for key in [String::new(), "a".repeat(256), "é".repeat(128)] {
        for redacted in [false, true] {
            let key = Value::Text(key.clone());
            let key = if redacted {
                Value::Tag(TO_BE_REDACTED_TAG, Box::new(key))
            } else {
                key
            };
            assert!(issue_from_preissuance(
                Value::Map(vec![(key, Value::from(1))]),
                &mut || [61; 16],
                &Sha256RedactionHasher
            )
            .is_err());
        }
    }
    for key in ["a".repeat(255), format!("{}a", "é".repeat(127))] {
        for redacted in [false, true] {
            let key = Value::Text(key.clone());
            let input_key = if redacted {
                Value::Tag(TO_BE_REDACTED_TAG, Box::new(key.clone()))
            } else {
                key.clone()
            };
            let issued = issue_from_preissuance(
                Value::Map(vec![(input_key, Value::from(1))]),
                &mut || [62; 16],
                &Sha256RedactionHasher,
            )
            .unwrap();
            let restored = sd_cwt::restore_for_holder(
                issued.value,
                issued.disclosures,
                &Sha256RedactionHasher,
            )
            .unwrap();
            assert_eq!(restored.value, Value::Map(vec![(key, Value::from(1))]));
        }
    }
}

fn counting_salts() -> impl FnMut() -> [u8; 16] {
    let mut next = 0u8;
    move || {
        next = next.wrapping_add(1);
        [next; 16]
    }
}

#[test]
fn issuance_rejects_redacting_never_redacted_root_claims() {
    for key in [1i64, 3, 4, 5, 6, 7, 8, 39] {
        let preissued = Value::Map(vec![(
            Value::Tag(TO_BE_REDACTED_TAG, Box::new(Value::from(key))),
            Value::from(1),
        )]);
        let error =
            issue_from_preissuance(preissued, &mut counting_salts(), &Sha256RedactionHasher)
                .unwrap_err();
        assert!(
            error.to_string().contains("must not be redacted"),
            "{error}"
        );
    }

    // The same numeric keys are ordinary inside nested application maps.
    let preissued = Value::Map(vec![(
        Value::from("address"),
        Value::Map(vec![(
            Value::Tag(TO_BE_REDACTED_TAG, Box::new(Value::from(1))),
            Value::from("street"),
        )]),
    )]);
    let issued =
        issue_from_preissuance(preissued, &mut counting_salts(), &Sha256RedactionHasher).unwrap();
    assert_eq!(issued.disclosures.len(), 1);
}

#[test]
fn issuance_applies_caller_limits_to_the_disclosures_it_creates() {
    let mut deep = Value::from(0);
    for _ in 0..70 {
        deep = Value::Array(vec![deep]);
    }
    let preissued = Value::Map(vec![(
        Value::Tag(TO_BE_REDACTED_TAG, Box::new(Value::from(2))),
        deep,
    )]);
    assert!(matches!(
        issue_from_preissuance(
            preissued.clone(),
            &mut counting_salts(),
            &Sha256RedactionHasher
        ),
        Err(Error::LimitExceeded { .. })
    ));

    let limits = ProcessingLimits {
        max_depth: 200,
        ..ProcessingLimits::default()
    };
    let issued = issue_from_preissuance_with_limits(
        preissued,
        &mut counting_salts(),
        &Sha256RedactionHasher,
        limits,
    )
    .unwrap();
    assert_eq!(issued.disclosures.len(), 1);
    let restored = restore_with_limits(
        issued.value,
        issued.disclosures,
        &Sha256RedactionHasher,
        RestoreMode::Holder,
        limits,
    )
    .unwrap();
    assert_eq!(restored.disclosed, 1);

    // Byte-encoded disclosures and full SD-CWT payloads must also honor limits.max_depth > 128.
    let mut very_deep = Value::from(0);
    for _ in 0..150 {
        very_deep = Value::Array(vec![very_deep]);
    }
    let deep_preissued = Value::Map(vec![
        (
            Value::from(iana::CWTClaimIss),
            Value::from("https://issuer.example"),
        ),
        (Value::from(iana::CWTClaimSub), Value::from("subject-deep")),
        (Value::from(iana::CWTClaimCnf), Value::Map(vec![])),
        (
            Value::Tag(TO_BE_REDACTED_TAG, Box::new(Value::from("nested"))),
            very_deep.clone(),
        ),
        (Value::from("plain_deep"), very_deep),
    ]);
    let deep_issued = issue_from_preissuance_with_limits(
        deep_preissued,
        &mut counting_salts(),
        &Sha256RedactionHasher,
        limits,
    )
    .unwrap();
    let encoded_disclosure = deep_issued.disclosures.as_slice()[0].encoded().to_vec();
    assert!(sd_cwt::Disclosure::from_encoded(encoded_disclosure.clone()).is_err());
    sd_cwt::Disclosure::from_encoded_with_limits(encoded_disclosure, limits).unwrap();

    let mut deep_msg =
        Sign1Message::new(Some(cbor2::to_canonical_vec(&deep_issued.value).unwrap()));
    set_sd_cwt_typ(&mut deep_msg.protected);
    set_sd_alg(&mut deep_msg.protected, iana::AlgorithmSHA_256);
    set_disclosures(
        &mut deep_msg.unprotected,
        deep_issued.disclosures.as_slice(),
    );
    let deep_wire = deep_msg.sign_and_encode(&Toy, None).unwrap();
    let (_decoded, deep_restored) = verify_validate_and_restore_sd_cwt(
        &Toy,
        &deep_wire,
        None,
        RestoreMode::Holder,
        SdCwtValidationOptions {
            limits,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(deep_restored.disclosed, 1);
}

#[test]
fn sd_cwt_accepts_ml_dsa_algorithms_and_reuses_cose2_iana_headers() {
    struct MlDsaToy(i64);
    impl Signer for MlDsaToy {
        fn alg(&self) -> Option<Label> {
            Some(self.0.into())
        }
        fn sign(&self, data: &[u8]) -> Result<Vec<u8>, Error> {
            Ok(tag(data))
        }
    }
    impl Verifier for MlDsaToy {
        fn alg(&self) -> Option<Label> {
            Some(self.0.into())
        }
        fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), Error> {
            if tag(data) == signature {
                Ok(())
            } else {
                Err(Error::verify("signature mismatch"))
            }
        }
    }

    assert_eq!(sd_cwt::HEADER_KCWT, iana::HeaderParameterKcwt);
    assert_eq!(HEADER_CWT_CLAIMS, iana::HeaderParameterCwtClaims);
    assert_eq!(HEADER_TYP, iana::HeaderParameterTyp);
    assert_eq!(
        (
            HEADER_SD_CLAIMS,
            sd_cwt::HEADER_SD_ALG,
            HEADER_SD_AEAD_ENCRYPTED_CLAIMS,
            sd_cwt::HEADER_SD_AEAD,
        ),
        (17, 170, 171, 172)
    );

    for alg in [
        iana::AlgorithmML_DSA_44,
        iana::AlgorithmML_DSA_65,
        iana::AlgorithmML_DSA_87,
    ] {
        let issuer = MlDsaToy(alg);
        let preissued = Value::Map(vec![
            (
                Value::from(iana::CWTClaimIss),
                Value::from("https://issuer.example"),
            ),
            (Value::from(iana::CWTClaimSub), Value::from("subject-pqc")),
            (Value::from(iana::CWTClaimCnf), Value::Map(vec![])),
            (
                Value::Tag(TO_BE_REDACTED_TAG, Box::new(Value::from("email"))),
                Value::from("pqc@example"),
            ),
        ]);
        let issued =
            issue_from_preissuance(preissued, &mut counting_salts(), &Sha256RedactionHasher)
                .unwrap();

        let mut msg = Sign1Message::new(Some(cbor2::to_canonical_vec(&issued.value).unwrap()));
        set_sd_cwt_typ(&mut msg.protected);
        set_sd_alg(&mut msg.protected, iana::AlgorithmSHA_256);
        set_disclosures(&mut msg.unprotected, issued.disclosures.as_slice());
        let wire = msg.sign_and_encode(&issuer, None).unwrap();

        let (_decoded, restored) = verify_validate_and_restore_sd_cwt(
            &issuer,
            &wire,
            None,
            RestoreMode::Holder,
            SdCwtValidationOptions::default(),
        )
        .unwrap();
        assert_eq!(restored.disclosed, 1);
    }
}
