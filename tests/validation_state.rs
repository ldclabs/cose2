mod common;

use common::{MockEncryptor, MockMacer, MockSigner, MockVerifier};
use cose2::{
    iana, CborLimits, Encrypt0Message, EncryptMessage, Error, Header, Mac0Message, MacMessage,
    Recipient, Sign1Message, SignMessage, Value,
};

fn direct_recipient() -> Recipient {
    let mut recipient = Recipient::new();
    recipient.unprotected.set_alg(iana::AlgorithmDirect);
    recipient.ciphertext = Some(vec![]);
    recipient
}

#[test]
fn external_signatures_and_tags_require_the_prepared_payload() {
    macro_rules! check {
        ($message:expr, $prepare:ident, $detached:ident, $set:ident) => {{
            let mut msg = $message;
            msg.$prepare(None, None, None).unwrap();
            msg.payload.as_mut().unwrap()[0] += 1;
            assert!(matches!(msg.$set(vec![1]), Err(Error::InvalidState(_))));
            assert!(msg.to_vec().is_err());
            msg.$prepare(None, None, None).unwrap();
            msg.unprotected.insert("transport", true);
            msg.$set(vec![2]).unwrap();
            assert!(msg.to_vec().is_ok());

            msg.$detached(None, None, b"external", None).unwrap();
            msg.payload = Some(Vec::new());
            assert!(matches!(msg.$set(vec![3]), Err(Error::InvalidState(_))));
            msg.payload = None;
            msg.$set(vec![3]).unwrap();
        }};
    }
    check!(
        Sign1Message::new(Some(vec![0])),
        prepare_signature,
        prepare_detached_signature,
        set_signature
    );
    check!(
        Mac0Message::new(Some(vec![0])),
        prepare_tag,
        prepare_detached_tag,
        set_tag
    );
    let mut mac = MacMessage::new(Some(vec![0]));
    mac.recipients.push(direct_recipient());
    check!(mac, prepare_tag, prepare_detached_tag, set_tag);
}

#[test]
fn external_multisignatures_bind_payload_mode_and_signer_order() {
    let mut msg = SignMessage::new(Some(vec![1]));
    let slots = || {
        vec![
            cose2::Signature::with_alg_kid(None, Some(b"a")),
            cose2::Signature::with_alg_kid(None, Some(b"b")),
        ]
    };
    let results = || [vec![1], vec![2]];
    msg.prepare_signatures(slots(), None).unwrap();
    msg.payload = Some(vec![2]);
    assert!(matches!(
        msg.set_signatures(results()),
        Err(Error::InvalidState(_))
    ));
    msg.payload = Some(vec![1]);
    msg.signatures.swap(0, 1);
    assert!(matches!(
        msg.set_signatures(results()),
        Err(Error::InvalidState(_))
    ));
    msg.signatures.swap(0, 1);
    msg.set_signatures(results()).unwrap();

    msg.prepare_detached_signatures(slots(), b"external", None)
        .unwrap();
    msg.payload = Some(Vec::new());
    assert!(matches!(
        msg.set_signatures(results()),
        Err(Error::InvalidState(_))
    ));
    msg.payload = None;
    msg.set_signatures(results()).unwrap();
}

#[test]
fn external_multisignatures_bind_unprotected_signer_algorithms() {
    let mut first = cose2::Signature::new();
    first.unprotected.set_alg(iana::AlgorithmEd25519);
    let mut second = cose2::Signature::new();
    second.unprotected.set_alg(iana::AlgorithmESP256);
    let mut msg = SignMessage::new(Some(vec![1]));
    msg.prepare_signatures(vec![first, second], None).unwrap();

    let results = || [vec![1], vec![2]];
    msg.signatures.swap(0, 1);
    assert!(matches!(
        msg.set_signatures(results()),
        Err(Error::InvalidState(_))
    ));
    msg.signatures.swap(0, 1);
    msg.set_signatures(results()).unwrap();
}

#[test]
fn external_encryption_binds_plaintext_and_nonce_headers() {
    macro_rules! check {
        ($message:expr) => {{
            let mut msg = $message;
            msg.unprotected.set_iv(vec![7; 12]);
            msg.prepare_encryption(None, None, 12, None, None).unwrap();
            msg.payload = Some(vec![2]);
            assert!(matches!(
                msg.set_ciphertext(vec![1], false),
                Err(Error::InvalidState(_))
            ));
            msg.payload = Some(vec![1]);
            msg.unprotected.set_iv(vec![8; 12]);
            assert!(matches!(
                msg.set_ciphertext(vec![1], true),
                Err(Error::InvalidState(_))
            ));
            msg.unprotected.remove(iana::HeaderParameterIV);
            msg.unprotected.set_partial_iv(vec![8]);
            assert!(matches!(
                msg.set_ciphertext(vec![1], false),
                Err(Error::InvalidState(_))
            ));
            msg.prepare_encryption(None, None, 12, Some(&[0; 12]), None)
                .unwrap();
            msg.unprotected.set_partial_iv(vec![9]);
            assert!(matches!(
                msg.set_ciphertext(vec![2], true),
                Err(Error::InvalidState(_))
            ));
            msg.unprotected.set_partial_iv(vec![8]);
            msg.unprotected.insert("transport", true);
            msg.set_ciphertext(vec![2], true).unwrap();
            assert!(msg.to_vec().is_ok());
        }};
    }
    check!(Encrypt0Message::new(Some(vec![1])));
    let mut msg = EncryptMessage::new(Some(vec![1]));
    msg.recipients.push(direct_recipient());
    check!(msg);
}

#[test]
fn signature_batches_commit_together_and_require_completed_slots() {
    let signer = MockSigner::new(iana::AlgorithmEd25519, b"key");
    let verifier = MockVerifier::new(iana::AlgorithmEd25519, b"key");
    let mut msg = SignMessage::new(Some(b"payload".to_vec()));
    msg.sign(&[&signer, &signer], None).unwrap();
    let encoded = msg.to_vec().unwrap();
    msg.signatures[1].protected.insert("changed", true);
    assert!(msg
        .set_signatures([b"first".to_vec(), b"other".to_vec()])
        .is_err());
    msg.signatures[1].protected.remove("changed");
    assert_eq!(msg.to_vec().unwrap(), encoded);
    msg.verify(&[&verifier], None).unwrap();

    msg.signatures.push(cose2::Signature::new());
    assert!(matches!(msg.to_vec(), Err(Error::InvalidState(_))));
    assert!(matches!(
        msg.verify(&[&verifier], None),
        Err(Error::InvalidState(_))
    ));
}

#[test]
fn recipient_edits_are_rechecked_before_using_the_content_key() {
    let macer = MockMacer::new(iana::AlgorithmHMAC_256_256, b"key");
    let mut mac = MacMessage::new(Some(vec![1]));
    mac.recipients.push(direct_recipient());
    mac.compute(&macer, None).unwrap();
    mac.recipients.clear();
    assert!(mac.verify(&macer, None).is_err());

    let encryptor = MockEncryptor::new(iana::AlgorithmA128GCM, b"key", 12);
    let mut msg = EncryptMessage::new(Some(vec![1]));
    msg.unprotected.set_iv(vec![0; 12]);
    msg.recipients.push(direct_recipient());
    let encoded = msg.encrypt_and_encode(&encryptor, None).unwrap();
    let mut decoded = EncryptMessage::from_slice(&encoded).unwrap();
    decoded.recipients[0]
        .protected
        .set_alg(iana::AlgorithmDirect);
    assert!(decoded.prepare_decryption(None, 12, None, None).is_err());
    assert!(decoded.decrypt(&encryptor, None).is_err());
    assert!(decoded.payload.is_none());
}

fn check_mutations<M: Clone>(
    message: &M,
    alg: i64,
    header: fn(&mut M) -> &mut Header,
    verify: impl Fn(&mut M) -> Result<(), Error>,
) {
    for mutation in 0..4 {
        let mut changed = message.clone();
        let unprotected = header(&mut changed);
        match mutation {
            0 => {
                unprotected.set_alg(alg);
            }
            1 => {
                unprotected.insert("private", true);
                unprotected.set_crit(["private"]);
            }
            2 => {
                unprotected.set_iv(vec![1; 12]);
                unprotected.set_partial_iv(vec![1]);
            }
            _ => {
                unprotected.insert(iana::HeaderParameterKid, true);
            }
        }
        assert!(
            verify(&mut changed).is_err(),
            "accepted malformed header mutation {mutation}"
        );
    }
    let mut valid = message.clone();
    header(&mut valid).insert("transport", "metadata");
    verify(&mut valid).unwrap();
}

#[test]
fn signature_verification_rechecks_mutated_header_buckets() {
    let signer = MockSigner::new(iana::AlgorithmEd25519, b"key");
    let verifier = MockVerifier::new(iana::AlgorithmEd25519, b"key");
    for detached in [false, true] {
        let mut sign1 = Sign1Message::new(Some(b"payload".to_vec()));
        let mut sign = SignMessage::new(Some(b"payload".to_vec()));
        if detached {
            sign1.sign_detached(&signer, b"payload", None).unwrap();
            sign.sign_detached(&[&signer], b"payload", None).unwrap();
        } else {
            sign1.sign(&signer, None).unwrap();
            sign.sign(&[&signer], None).unwrap();
        }
        check_mutations(
            &sign1,
            iana::AlgorithmEd25519,
            |m| &mut m.unprotected,
            |m| {
                if detached {
                    m.verify_detached(&verifier, b"payload", None)
                } else {
                    m.verify(&verifier, None)
                }
            },
        );
        let verify = |m: &mut SignMessage| {
            if detached {
                m.verify_detached(&[&verifier], b"payload", None)
            } else {
                m.verify(&[&verifier], None)
            }
        };
        check_mutations(
            &sign,
            iana::AlgorithmEd25519,
            |m| &mut m.signatures[0].unprotected,
            verify,
        );
        sign.unprotected.insert("private", true);
        sign.unprotected.set_crit(["private"]);
        assert!(verify(&mut sign).is_err());
    }
}

#[test]
fn mac_verification_rechecks_mutated_header_buckets() {
    let macer = MockMacer::new(iana::AlgorithmHMAC_256_256, b"key");
    for detached in [false, true] {
        let mut mac0 = Mac0Message::new(Some(b"payload".to_vec()));
        let mut mac = MacMessage::new(Some(b"payload".to_vec()));
        mac.recipients.push(direct_recipient());
        if detached {
            mac0.compute_detached(&macer, b"payload", None).unwrap();
            mac.compute_detached(&macer, b"payload", None).unwrap();
        } else {
            mac0.compute(&macer, None).unwrap();
            mac.compute(&macer, None).unwrap();
        }
        check_mutations(
            &mac0,
            iana::AlgorithmHMAC_256_256,
            |m| &mut m.unprotected,
            |m| {
                if detached {
                    m.verify_detached(&macer, b"payload", None)
                } else {
                    m.verify(&macer, None)
                }
            },
        );
        check_mutations(
            &mac,
            iana::AlgorithmHMAC_256_256,
            |m| &mut m.unprotected,
            |m| {
                if detached {
                    m.verify_detached(&macer, b"payload", None)
                } else {
                    m.verify(&macer, None)
                }
            },
        );
    }
}

#[test]
fn decryption_rechecks_mutated_header_buckets() {
    let encryptor = MockEncryptor::new(iana::AlgorithmA128GCM, b"key", 12);
    for detached in [false, true] {
        let mut encrypt0 = Encrypt0Message::new(Some(b"payload".to_vec()));
        let mut encrypt = EncryptMessage::new(Some(b"payload".to_vec()));
        encrypt0.unprotected.set_iv(vec![1; 12]);
        encrypt.unprotected.set_iv(vec![1; 12]);
        encrypt.recipients.push(direct_recipient());
        if detached {
            encrypt0.encrypt_detached(&encryptor, None).unwrap();
            encrypt.encrypt_detached(&encryptor, None).unwrap();
        } else {
            encrypt0.encrypt(&encryptor, None).unwrap();
            encrypt.encrypt(&encryptor, None).unwrap();
        }
        let ciphertext0 = encrypt0.ciphertext().to_vec();
        let ciphertext = encrypt.ciphertext().to_vec();
        check_mutations(
            &encrypt0,
            iana::AlgorithmA128GCM,
            |m| &mut m.unprotected,
            |m| {
                if detached {
                    m.decrypt_detached(&encryptor, &ciphertext0, None)
                } else {
                    m.decrypt(&encryptor, None)
                }
                .map(|_| ())
            },
        );
        check_mutations(
            &encrypt,
            iana::AlgorithmA128GCM,
            |m| &mut m.unprotected,
            |m| {
                if detached {
                    m.decrypt_detached(&encryptor, &ciphertext, None)
                } else {
                    m.decrypt(&encryptor, None)
                }
                .map(|_| ())
            },
        );
        check_mutations(
            &encrypt0,
            iana::AlgorithmA128GCM,
            |m| &mut m.unprotected,
            |m| {
                m.prepare_decryption(Some(iana::AlgorithmA128GCM.into()), 12, None, None)
                    .map(|_| ())
            },
        );
        check_mutations(
            &encrypt,
            iana::AlgorithmA128GCM,
            |m| &mut m.unprotected,
            |m| {
                m.prepare_decryption(Some(iana::AlgorithmA128GCM.into()), 12, None, None)
                    .map(|_| ())
            },
        );
    }
}

#[test]
fn direct_wire_byte_decoding_keeps_type_checks_for_every_message() {
    type Decode = fn(&[u8]) -> Result<(), Error>;
    let cases: &[(u64, Decode)] = &[
        (18, |b| Sign1Message::from_slice(b).map(|_| ())),
        (98, |b| SignMessage::from_slice(b).map(|_| ())),
        (17, |b| Mac0Message::from_slice(b).map(|_| ())),
        (97, |b| MacMessage::from_slice(b).map(|_| ())),
        (16, |b| Encrypt0Message::from_slice(b).map(|_| ())),
        (96, |b| EncryptMessage::from_slice(b).map(|_| ())),
    ];
    let bytes = || Value::Bytes(b"payload".to_vec());
    let recipients = Value::Array(vec![cbor2::from_slice::<Value>(
        &direct_recipient().to_vec().unwrap(),
    )
    .unwrap()]);
    for &(tag, decode) in cases {
        let mut body = vec![Value::Bytes(vec![]), Value::Map(vec![]), bytes()];
        match tag {
            17 | 18 => body.push(bytes()),
            96 => body.push(recipients.clone()),
            97 => {
                body.push(bytes());
                body.push(recipients.clone());
            }
            98 => body.push(Value::Array(vec![Value::Array(vec![
                Value::Bytes(vec![]),
                Value::Map(vec![]),
                bytes(),
            ])])),
            _ => {}
        }
        let encode = |body| cbor2::to_vec(&Value::Tag(tag, Box::new(Value::Array(body)))).unwrap();
        decode(&encode(body.clone())).unwrap();
        let indices: &[usize] = if matches!(tag, 17 | 18 | 97) {
            &[0, 2, 3]
        } else {
            &[0, 2]
        };
        for &index in indices {
            for invalid in [
                Value::Array(vec![]),
                Value::Tag(24, Box::new(bytes())),
                Value::Bool(false),
            ] {
                let mut invalid_body = body.clone();
                invalid_body[index] = invalid;
                assert!(
                    decode(&encode(invalid_body)).is_err(),
                    "tag={tag}, field={index}"
                );
            }
        }
        // The payload/ciphertext slot permits null; protected never does.
        let mut detached = body.clone();
        detached[2] = Value::Null;
        decode(&encode(detached)).unwrap();
        let mut undefined = body.clone();
        undefined[2] = Value::Simple(cbor2::Simple::new(23).unwrap());
        assert!(decode(&encode(undefined)).is_err());
        if tag == 98 {
            let mut invalid_signature = body.clone();
            let Value::Array(signatures) = &mut invalid_signature[3] else {
                unreachable!()
            };
            let Value::Array(signature) = &mut signatures[0] else {
                unreachable!()
            };
            signature[2] = Value::Array(vec![]);
            assert!(decode(&encode(invalid_signature)).is_err());
        }
        body[0] = Value::Null;
        assert!(decode(&encode(body)).is_err());
    }
}

#[test]
fn indefinite_byte_strings_still_decode_into_final_buffers() {
    // Indefinite byte strings are allowed in ordinary COSE, including the
    // protected field itself. Its concatenated contents must be kept verbatim.
    let encoded = hex::decode("845f42a1014132ffa05f4261624163ff5f41644165ff").unwrap();
    let message = Sign1Message::from_slice(&encoded).unwrap();
    assert_eq!(message.protected_raw(), &[0xa1, 0x01, 0x32]);
    assert_eq!(message.payload.as_deref(), Some(b"abc".as_slice()));
    assert_eq!(message.signature(), b"de");
}

#[test]
fn sign1_decode_limits_cover_the_whole_message_and_headers_can_be_rechecked() {
    let signer = MockSigner::new(iana::AlgorithmEdDSA, b"key");
    let mut message = Sign1Message::new(Some(b"payload".to_vec()));
    message.unprotected.insert(
        "nested",
        Value::Array(vec![Value::Array(vec![Value::from(1)])]),
    );
    let encoded = message.sign_and_encode(&signer, None).unwrap();

    let decoded = Sign1Message::from_slice_with_limits(&encoded, CborLimits::default()).unwrap();
    assert_eq!(decoded, Sign1Message::from_slice(&encoded).unwrap());
    decoded.validate_headers().unwrap();
    let shallow = CborLimits {
        max_depth: 2,
        ..CborLimits::default()
    };
    assert!(matches!(
        Sign1Message::from_slice_with_limits(&encoded, shallow),
        Err(Error::LimitExceeded { .. })
    ));

    // [h'', {}, (_ h'01'), h'']
    let indefinite = [0x84, 0x40, 0xa0, 0x5f, 0x41, 0x01, 0xff, 0x40];
    assert!(Sign1Message::from_slice(&indefinite).is_ok());
    let definite = CborLimits {
        require_definite: true,
        ..CborLimits::default()
    };
    assert!(Sign1Message::from_slice_with_limits(&indefinite, definite).is_err());

    let mut changed = decoded.clone();
    changed.protected.set_alg(iana::AlgorithmES256);
    assert!(matches!(
        changed.validate_headers(),
        Err(Error::InvalidState(_))
    ));
    let mut collision = decoded;
    collision.unprotected.set_alg(iana::AlgorithmEdDSA);
    assert!(collision.validate_headers().is_err());
}

#[test]
fn sign1_counts_protected_string_chunks_against_the_remaining_budget() {
    // Five outer items and four inside the protected map {4: (_ h'01')}.
    let wire = [0x84, 0x46, 0xa1, 4, 0x5f, 0x41, 1, 0xff, 0xa0, 0x40, 0x40];
    let mut limits = CborLimits {
        max_items: 9,
        ..Default::default()
    };
    Sign1Message::from_slice_with_limits(&wire, limits).unwrap();
    limits.max_items -= 1;
    assert!(matches!(
        Sign1Message::from_slice_with_limits(&wire, limits),
        Err(Error::LimitExceeded { .. })
    ));
}

#[test]
fn sign1_allows_empty_containers_at_the_depth_boundary() {
    let wire = [0x84, 0x40, 0xa0, 0x40, 0x40];
    let limits = CborLimits {
        max_depth: 1,
        ..Default::default()
    };
    cose2::validate_cbor(&wire, limits).unwrap();
    Sign1Message::from_slice_with_limits(&wire, limits).unwrap();
    // A nonempty unprotected map has children at depth two.
    let deeper = [0x84, 0x40, 0xa1, 1, 0x26, 0x40, 0x40];
    assert!(matches!(
        Sign1Message::from_slice_with_limits(&deeper, limits),
        Err(Error::LimitExceeded { .. })
    ));
}

#[test]
fn limits_propagate_to_embedded_protected_headers_and_high_depths() {
    // [h'bf0126ff', {}, h'00', h''] — indefinite-length protected header map
    let indefinite_protected = [0x84, 0x44, 0xbf, 0x01, 0x26, 0xff, 0xa0, 0x41, 0x00, 0x40];
    assert!(Sign1Message::from_slice(&indefinite_protected).is_ok());
    let definite = CborLimits {
        require_definite: true,
        ..CborLimits::default()
    };
    assert!(Sign1Message::from_slice_with_limits(&indefinite_protected, definite).is_err());

    // Depth 260 exceeds cbor2's default 128/256 limit when caller permits 300.
    let depth = 260usize;
    let mut nested = Vec::with_capacity(depth + 1);
    nested.resize(depth, 0x81);
    nested.push(0x00);
    let deep_limits = CborLimits {
        max_depth: 300,
        max_items: 1_000,
        require_definite: true,
    };
    cose2::validate_cbor(&nested, deep_limits).unwrap();

    // Sign1Message [h'', {-100: <depth-260 array>}, h'', h'']
    let mut sign1_deep = vec![0x84, 0x40, 0xa1, 0x38, 0x63];
    sign1_deep.extend_from_slice(&nested);
    sign1_deep.extend_from_slice(&[0x40, 0x40]);
    let decoded = Sign1Message::from_slice_with_limits(&sign1_deep, deep_limits).unwrap();
    assert!(decoded.unprotected.contains_key(-100));
}

#[test]
fn key_set_rejects_malformed_utf8_in_ignored_entries_and_tag_strip_handles_large_arrays() {
    let mut valid_key = cose2::Key::new();
    valid_key.set_kty(iana::KeyTypeSymmetric);
    valid_key.insert(iana::SymmetricKeyParameterK, vec![1u8; 16]);
    let valid_bytes = valid_key.to_vec().unwrap();

    // 2-element array: [valid_key, {1: <invalid UTF-8 tstr 0x62 ff ff>}]
    let mut bad_utf8_set = vec![0x82];
    bad_utf8_set.extend_from_slice(&valid_bytes);
    bad_utf8_set.extend_from_slice(&[0xa1, 0x01, 0x62, 0xff, 0xff]);
    assert!(cose2::KeySet::from_slice(&bad_utf8_set).is_err());

    // Tagged CBOR item with > 100,000 items should still strip known COSE/CWT tags.
    let count = 100_005u32;
    let mut large_tagged = vec![
        0xd9, 0xd9, 0xf7, // tag(55799)
        0xd8, 0x3d, // tag(61)
        0xd2, // tag(18)
        0x9a,
    ];
    large_tagged.extend_from_slice(&count.to_be_bytes());
    large_tagged.resize(large_tagged.len() + count as usize, 0x00);
    let untagged = cose2::tag::remove_cbor_tag(&large_tagged);
    assert_eq!(untagged[0], 0x9a);
}
