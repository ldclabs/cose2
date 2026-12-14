//! Internal helpers shared by the message modules.

use crate::{
    header::{encode_protected_unchecked, validate_header_buckets, validate_layer},
    map::write_head,
    EncryptionContext, Error, Header, Label,
};

#[cfg(test)]
pub(crate) fn assert_wire_array<T: cbor2::Cbor>(tag: Option<u64>) {
    assert_eq!(T::TAG, tag);
    assert!(T::ARRAY);
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) enum OperationState<Inputs = ()> {
    #[default]
    New,
    Prepared,
    Awaiting(Inputs),
    Complete,
}

impl<Inputs> OperationState<Inputs> {
    pub(crate) fn initialized(&self) -> bool {
        !matches!(self, Self::New)
    }

    pub(crate) fn complete(&self) -> bool {
        matches!(self, Self::Complete)
    }

    /// Returns [`Error::InvalidState`] with `message` unless complete.
    pub(crate) fn require_complete(&self, message: &str) -> Result<(), Error> {
        if self.complete() {
            Ok(())
        } else {
            Err(Error::InvalidState(message.into()))
        }
    }
}

/// Exact input retained only while waiting for an external operation.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct PreparedPayload(Option<Box<[u8]>>);

impl std::fmt::Debug for PreparedPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("PreparedPayload")
            .field(&self.0.as_ref().map(|bytes| bytes.len()))
            .finish()
    }
}

impl PreparedPayload {
    pub(crate) fn new(payload: Option<&[u8]>) -> Self {
        Self(payload.map(Into::into))
    }

    pub(crate) fn check(&self, payload: Option<&[u8]>) -> Result<(), Error> {
        if self.0.as_deref() != payload {
            return Err(Error::invalid_state("payload changed after preparation"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PreparedEncryption {
    plaintext: PreparedPayload,
    iv: Option<Box<[u8]>>,
    partial_iv: Option<Box<[u8]>>,
}

impl PreparedEncryption {
    pub(crate) fn new(payload: Option<&[u8]>, unprotected: &Header) -> Result<Self, Error> {
        Ok(Self {
            plaintext: PreparedPayload::new(payload),
            iv: unprotected.iv()?.map(Into::into),
            partial_iv: unprotected.partial_iv()?.map(Into::into),
        })
    }

    pub(crate) fn check(&self, payload: Option<&[u8]>, unprotected: &Header) -> Result<(), Error> {
        self.plaintext.check(payload)?;
        if self.iv.as_deref() != unprotected.iv()?
            || self.partial_iv.as_deref() != unprotected.partial_iv()?
        {
            return Err(Error::invalid_state(
                "IV or Partial IV changed after preparation",
            ));
        }
        Ok(())
    }
}

/// Fills in `alg`/`kid`, validates both buckets and returns the canonical
/// protected bytes that the cryptographic operation will authenticate.
pub(crate) fn prepare_headers(
    protected: &mut Header,
    unprotected: &mut Header,
    alg: Option<Label>,
    kid: Option<&[u8]>,
) -> Result<Vec<u8>, Error> {
    ensure_protected_alg(protected, unprotected, alg)?;
    ensure_unprotected_kid(protected, unprotected, kid)?;
    validate_header_buckets(protected, unprotected)?;
    encode_protected_unchecked(protected)
}

/// Readies a layer to store an externally produced result: rechecks prepared
/// protected bytes, or encodes them canonically for a newly built layer.
pub(crate) fn sync_protected_raw<Inputs>(
    protected: &Header,
    unprotected: &Header,
    protected_raw: &mut Vec<u8>,
    state: &OperationState<Inputs>,
) -> Result<(), Error> {
    if let Some(raw) = protected_raw_for_result(protected, unprotected, protected_raw, state)? {
        *protected_raw = raw;
    }
    Ok(())
}

/// Returns new protected bytes only for a layer that has never been prepared.
pub(crate) fn protected_raw_for_result<Inputs>(
    protected: &Header,
    unprotected: &Header,
    protected_raw: &[u8],
    state: &OperationState<Inputs>,
) -> Result<Option<Vec<u8>>, Error> {
    if state.initialized() {
        validate_layer(protected, unprotected, protected_raw)?;
        Ok(None)
    } else {
        validate_header_buckets(protected, unprotected)?;
        encode_protected_unchecked(protected).map(Some)
    }
}

pub(crate) fn key_ops_allow(ops: Option<&[Label]>, allowed: &[i64]) -> bool {
    ops.is_none_or(|ops| {
        ops.iter()
            .any(|op| matches!(op, Label::Int(value) if allowed.contains(value)))
    })
}

#[cfg(any(
    feature = "crypto-ring",
    feature = "crypto-aws-lc-rs",
    feature = "crypto-aes-gcm"
))]
pub(crate) fn require_key_ops(
    ops: &Option<Vec<Label>>,
    allowed: &[i64],
    operation: &str,
) -> Result<(), Error> {
    if key_ops_allow(ops.as_deref(), allowed) {
        Ok(())
    } else {
        Err(Error::key_operation(format!(
            "COSE_Key key_ops does not permit {operation}"
        )))
    }
}

/// Returns an embedded payload, or an error that points callers at the
/// detached-payload API.
pub(crate) fn require_embedded_payload<'a>(
    payload: &'a Option<Vec<u8>>,
    operation: &str,
) -> Result<&'a [u8], Error> {
    payload.as_deref().ok_or_else(|| {
        Error::Custom(format!(
            "{operation} requires an embedded payload; use the detached-payload API"
        ))
    })
}

/// Returns plaintext for encryption, requiring callers to make empty
/// plaintext explicit as `Some(Vec::new())`.
pub(crate) fn require_plaintext<'a>(
    payload: &'a Option<Vec<u8>>,
    operation: &str,
) -> Result<&'a [u8], Error> {
    payload.as_deref().ok_or_else(|| {
        Error::Custom(format!(
            "{operation} requires a plaintext payload; use Some(Vec::new()) for empty plaintext"
        ))
    })
}

pub(crate) fn head_len(argument: u64) -> usize {
    match argument {
        0..=23 => 1,
        24..=0xff => 2,
        0x100..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

pub(crate) fn bstr_encoded_len(bytes: &[u8]) -> usize {
    head_len(bytes.len() as u64) + bytes.len()
}

pub(crate) fn opt_bstr_encoded_len(bytes: Option<&[u8]>) -> usize {
    bytes.map_or(1, bstr_encoded_len)
}

pub(crate) fn write_bstr(out: &mut Vec<u8>, bytes: &[u8]) {
    write_head(out, 2, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

pub(crate) fn write_opt_bstr(out: &mut Vec<u8>, bytes: Option<&[u8]>) {
    match bytes {
        Some(bytes) => write_bstr(out, bytes),
        None => out.push(0xf6),
    }
}

/// Serializes a fixed COSE `*_structure` `[context, bstr...]` array directly
/// into a single pre-sized buffer.
pub(crate) fn encode_structure(context: &str, fields: &[&[u8]]) -> Result<Vec<u8>, Error> {
    let count = 1 + fields.len();
    let mut cap = head_len(count as u64) + head_len(context.len() as u64) + context.len();
    for field in fields {
        cap = cap
            .checked_add(bstr_encoded_len(field))
            .ok_or_else(|| Error::custom("encoded CBOR size overflow"))?;
    }
    let mut out = Vec::with_capacity(cap);
    write_head(&mut out, 4, count as u64);
    write_head(&mut out, 3, context.len() as u64);
    out.extend_from_slice(context.as_bytes());
    for field in fields {
        write_bstr(&mut out, field);
    }
    Ok(out)
}

/// Begins a prefixed COSE message array `[protected_raw, unprotected, body, ...]`.
pub(crate) fn begin_message_array(
    prefix: &[u8],
    arity: u64,
    protected_raw: &[u8],
    unprotected: &Header,
    body: Option<&[u8]>,
    extra_hint: usize,
) -> Result<Vec<u8>, Error> {
    let hint = prefix
        .len()
        .saturating_add(1)
        .saturating_add(bstr_encoded_len(protected_raw))
        .saturating_add(unprotected.len().saturating_mul(16) + 1)
        .saturating_add(opt_bstr_encoded_len(body))
        .saturating_add(extra_hint);
    let mut out = Vec::with_capacity(hint);
    out.extend_from_slice(prefix);
    write_head(&mut out, 4, arity);
    write_bstr(&mut out, protected_raw);
    unprotected.write_canonical_unchecked(&mut out)?;
    write_opt_bstr(&mut out, body);
    Ok(out)
}

pub(crate) fn write_recipients_array(
    out: &mut Vec<u8>,
    recipients: &[crate::Recipient],
) -> Result<(), Error> {
    write_head(out, 4, recipients.len() as u64);
    for recipient in recipients {
        recipient.write_canonical_to(out)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn prepare_auth_input(
    context: &str,
    op_name: &str,
    protected: &mut Header,
    unprotected: &mut Header,
    payload_field: &Option<Vec<u8>>,
    detached_payload: Option<&[u8]>,
    alg: Option<Label>,
    kid: Option<&[u8]>,
    external_aad: Option<&[u8]>,
    protected_raw: &mut Vec<u8>,
    out_tag: &mut Vec<u8>,
    state: &mut OperationState<PreparedPayload>,
) -> Result<Vec<u8>, Error> {
    let payload = match detached_payload {
        Some(bytes) => bytes,
        None => require_embedded_payload(payload_field, op_name)?,
    };
    let raw = prepare_headers(protected, unprotected, alg, kid)?;
    let input = encode_structure(context, &[&raw, external_aad.unwrap_or_default(), payload])?;
    *protected_raw = raw;
    out_tag.clear();
    *state = OperationState::Prepared;
    Ok(input)
}

pub(crate) fn attach_auth_result(
    protected: &Header,
    unprotected: &Header,
    payload: Option<&[u8]>,
    protected_raw: &mut Vec<u8>,
    out_tag: &mut Vec<u8>,
    state: &mut OperationState<PreparedPayload>,
    value: Vec<u8>,
) -> Result<(), Error> {
    if let OperationState::Awaiting(inputs) = state {
        inputs.check(payload)?;
    }
    sync_protected_raw(protected, unprotected, protected_raw, state)?;
    *out_tag = value;
    *state = OperationState::Complete;
    Ok(())
}

pub(crate) fn verify_layer_headers(
    protected: &Header,
    unprotected: &Header,
    protected_raw: &[u8],
    understood_crit: &[Label],
    expected_alg: Option<Label>,
    recheck: bool,
) -> Result<(), Error> {
    if recheck {
        validate_layer(protected, unprotected, protected_raw)?;
    }
    protected.ensure_crit_understood(understood_crit)?;
    check_protected_alg(protected, unprotected, expected_alg)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn prepare_aead_context(
    context: &str,
    op_name: &str,
    protected: &mut Header,
    unprotected: &mut Header,
    payload: &Option<Vec<u8>>,
    alg: Option<Label>,
    kid: Option<&[u8]>,
    nonce_size: usize,
    base_iv: Option<&[u8]>,
    external_aad: Option<&[u8]>,
    protected_raw: &mut Vec<u8>,
    ciphertext: &mut Vec<u8>,
    ciphertext_detached: &mut bool,
) -> Result<EncryptionContext, Error> {
    let raw = prepare_headers(protected, unprotected, alg, kid)?;
    require_plaintext(payload, op_name)?;
    let nonce = nonce_from_header_values(protected, unprotected, nonce_size, base_iv)?;
    let aad = encode_structure(context, &[&raw, external_aad.unwrap_or(&[])])?;
    *protected_raw = raw;
    ciphertext.clear();
    *ciphertext_detached = false;
    Ok(EncryptionContext { nonce, aad })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn prepare_aead_decryption_context(
    context: &str,
    protected: &Header,
    unprotected: &Header,
    protected_raw: &[u8],
    alg: Option<Label>,
    nonce_size: usize,
    base_iv: Option<&[u8]>,
    external_aad: Option<&[u8]>,
    understood_crit: &[Label],
    recheck: bool,
) -> Result<EncryptionContext, Error> {
    verify_layer_headers(
        protected,
        unprotected,
        protected_raw,
        understood_crit,
        alg,
        recheck,
    )?;
    let nonce = nonce_from_header_values(protected, unprotected, nonce_size, base_iv)?;
    let aad = encode_structure(context, &[protected_raw, external_aad.unwrap_or(&[])])?;
    Ok(EncryptionContext { nonce, aad })
}

pub(crate) fn next_seq_field<'de, A, T>(seq: &mut A, missing: &str) -> Result<T, A::Error>
where
    A: serde::de::SeqAccess<'de>,
    T: serde::Deserialize<'de>,
{
    seq.next_element()?
        .ok_or_else(|| serde::de::Error::custom(missing))
}

/// Shared boilerplate for COSE top-level message encoding and Hash Envelope lookup.
macro_rules! impl_cose_encoding_methods {
    ($tag_const:expr, $prefix:expr, $cwt_prefix:expr) => {
        /// Encodes this message to tagged COSE bytes.
        pub fn to_vec(&self) -> Result<Vec<u8>, Error> {
            self.encode($prefix, true)
        }

        /// Encodes this tagged COSE message as a CWT (`61(COSE_Tagged(...))`).
        pub fn to_cwt_vec(&self) -> Result<Vec<u8>, Error> {
            self.encode($cwt_prefix, true)
        }

        /// Encodes this message to canonical COSE bytes without the CBOR tag.
        pub fn to_untagged_vec(&self) -> Result<Vec<u8>, Error> {
            self.encode(&[], true)
        }

        /// Returns the protected-header bytes used in the authenticated structure.
        pub fn protected_raw(&self) -> &[u8] {
            &self.protected_raw
        }

        /// The on-the-wire CBOR tag for this COSE message type.
        pub const TAG: u64 = $tag_const;
    };
}

macro_rules! impl_hash_envelope_method {
    () => {
        /// Extracts and validates RFC 9995 Hash Envelope metadata from this message.
        pub fn hash_envelope(&self) -> Result<crate::HashEnvelope, Error> {
            if self.state.initialized() {
                validate_layer(&self.protected, &self.unprotected, &self.protected_raw)?;
            } else {
                validate_header_buckets(&self.protected, &self.unprotected)?;
            }
            crate::HashEnvelope::from_headers(&self.protected, &self.unprotected)
        }
    };
}

macro_rules! impl_single_auth_methods {
    (
        msg: $msg_ty:ident,
        name: $msg_name:literal,
        context: $context:literal,
        prefix: $prefix:expr,
        field: $tag_field:ident,
        to_be_fn: $to_be_fn:ident,
        prepare_fn: $prepare_fn:ident,
        prepare_detached_fn: $prepare_detached_fn:ident,
        prepare_input_fn: $prepare_input_fn:ident,
        create_trait: $create_trait:ident,
        create_call: $create_call:ident,
        create_fn: $create_fn:ident,
        create_detached_fn: $create_detached_fn:ident,
        create_encode_fn: $create_encode_fn:ident,
        create_detached_encode_fn: $create_detached_encode_fn:ident,
        verify_trait: $verify_trait:ident,
        accessor_fn: $accessor_fn:ident $(,)?
    ) => {
        /// Creates a new message with the given payload.
        pub fn new(payload: Option<Vec<u8>>) -> Self {
            $msg_ty {
                payload,
                ..Default::default()
            }
        }

        /// Encodes the authenticated structure (`Sig_structure` or `MAC_structure`).
        pub fn $to_be_fn(
            protected_raw: &[u8],
            external_aad: &[u8],
            payload: &[u8],
        ) -> Result<Vec<u8>, Error> {
            util::encode_structure($context, &[protected_raw, external_aad, payload])
        }

        /// Prepares this embedded-payload message for an externally produced signature or tag.
        pub fn $prepare_fn(
            &mut self,
            alg: Option<Label>,
            kid: Option<&[u8]>,
            external_aad: Option<&[u8]>,
        ) -> Result<Vec<u8>, Error> {
            let input = self.$prepare_input_fn(alg, kid, None, external_aad)?;
            self.state =
                util::OperationState::Awaiting(util::PreparedPayload::new(self.payload.as_deref()));
            Ok(input)
        }

        /// Prepares this detached-payload message for an externally produced signature or tag.
        pub fn $prepare_detached_fn(
            &mut self,
            alg: Option<Label>,
            kid: Option<&[u8]>,
            detached_payload: &[u8],
            external_aad: Option<&[u8]>,
        ) -> Result<Vec<u8>, Error> {
            let input = self.$prepare_input_fn(alg, kid, Some(detached_payload), external_aad)?;
            self.payload = None;
            self.state = util::OperationState::Awaiting(util::PreparedPayload::new(None));
            Ok(input)
        }

        /// Authenticates the embedded payload, filling in `alg`/`kid` headers as needed.
        pub fn $create_fn(
            &mut self,
            provider: &dyn $create_trait,
            external_aad: Option<&[u8]>,
        ) -> Result<(), Error> {
            let input =
                self.$prepare_input_fn(provider.alg(), provider.kid(), None, external_aad)?;
            self.$tag_field = provider.$create_call(&input)?;
            self.state = util::OperationState::Complete;
            Ok(())
        }

        /// Authenticates a detached payload.
        pub fn $create_detached_fn(
            &mut self,
            provider: &dyn $create_trait,
            detached_payload: &[u8],
            external_aad: Option<&[u8]>,
        ) -> Result<(), Error> {
            let input = self.$prepare_input_fn(
                provider.alg(),
                provider.kid(),
                Some(detached_payload),
                external_aad,
            )?;
            self.$tag_field = provider.$create_call(&input)?;
            self.payload = None;
            self.state = util::OperationState::Complete;
            Ok(())
        }

        /// Authenticates and encodes the message to tagged COSE bytes.
        pub fn $create_encode_fn(
            &mut self,
            provider: &dyn $create_trait,
            external_aad: Option<&[u8]>,
        ) -> Result<Vec<u8>, Error> {
            self.$create_fn(provider, external_aad)?;
            self.encode($prefix, false)
        }

        /// Authenticates a detached payload and encodes the message to tagged COSE bytes.
        pub fn $create_detached_encode_fn(
            &mut self,
            provider: &dyn $create_trait,
            detached_payload: &[u8],
            external_aad: Option<&[u8]>,
        ) -> Result<Vec<u8>, Error> {
            self.$create_detached_fn(provider, detached_payload, external_aad)?;
            self.encode($prefix, false)
        }

        /// Verifies the embedded payload.
        pub fn verify(
            &self,
            verifier: &dyn $verify_trait,
            external_aad: Option<&[u8]>,
        ) -> Result<(), Error> {
            self.state
                .require_complete(concat!($msg_name, " must be decoded before verifying"))?;
            let payload =
                util::require_embedded_payload(&self.payload, concat!($msg_name, "::verify"))?;
            self.verify_payload(verifier, payload, external_aad.unwrap_or(&[]), true)
        }

        /// Verifies a detached payload.
        pub fn verify_detached(
            &self,
            verifier: &dyn $verify_trait,
            detached_payload: &[u8],
            external_aad: Option<&[u8]>,
        ) -> Result<(), Error> {
            self.state
                .require_complete(concat!($msg_name, " must be decoded before verifying"))?;
            if self.payload.is_some() {
                return Err(Error::Custom(
                    concat!($msg_name, " carries an embedded payload; use verify").into(),
                ));
            }
            self.verify_payload(
                verifier,
                detached_payload,
                external_aad.unwrap_or(&[]),
                true,
            )
        }

        /// Decodes and verifies a message in one step.
        pub fn verify_and_decode(
            verifier: &dyn $verify_trait,
            data: &[u8],
            external_aad: Option<&[u8]>,
        ) -> Result<Self, Error> {
            let msg = Self::from_slice(data)?;
            let payload =
                util::require_embedded_payload(&msg.payload, concat!($msg_name, "::verify"))?;
            msg.verify_payload(verifier, payload, external_aad.unwrap_or(&[]), false)?;
            Ok(msg)
        }

        /// Decodes and verifies a detached-payload message in one step.
        pub fn verify_detached_and_decode(
            verifier: &dyn $verify_trait,
            data: &[u8],
            detached_payload: &[u8],
            external_aad: Option<&[u8]>,
        ) -> Result<Self, Error> {
            let msg = Self::from_slice(data)?;
            if msg.payload.is_some() {
                return Err(Error::Custom(
                    concat!($msg_name, " carries an embedded payload; use verify").into(),
                ));
            }
            msg.verify_payload(
                verifier,
                detached_payload,
                external_aad.unwrap_or(&[]),
                false,
            )?;
            Ok(msg)
        }

        /// Returns the signature or authentication tag bytes (empty until produced/decoded).
        pub fn $accessor_fn(&self) -> &[u8] {
            &self.$tag_field
        }
    };
}

macro_rules! impl_aead_message_methods {
    ($msg_ty:ident, $msg_name:literal, $context:literal, $prefix:expr) => {
        /// Creates a new message with the given plaintext payload.
        pub fn new(payload: Option<Vec<u8>>) -> Self {
            $msg_ty {
                payload,
                ..Default::default()
            }
        }

        /// Encodes the `Enc_structure` (additional authenticated data, RFC 9052 §5.3).
        pub fn to_be_encrypted(
            protected_raw: &[u8],
            external_aad: &[u8],
        ) -> Result<Vec<u8>, Error> {
            util::encode_structure($context, &[protected_raw, external_aad])
        }

        /// Prepares this decoded message for external decryption.
        pub fn prepare_decryption(
            &self,
            alg: Option<Label>,
            nonce_size: usize,
            base_iv: Option<&[u8]>,
            external_aad: Option<&[u8]>,
        ) -> Result<EncryptionContext, Error> {
            self.prepare_decryption_with_crit(alg, nonce_size, base_iv, external_aad, &[])
        }

        /// Prepares external decryption while accepting application critical headers.
        pub fn prepare_decryption_with_crit(
            &self,
            alg: Option<Label>,
            nonce_size: usize,
            base_iv: Option<&[u8]>,
            external_aad: Option<&[u8]>,
            understood_critical_headers: &[Label],
        ) -> Result<EncryptionContext, Error> {
            self.prepare_decryption_inner(
                alg,
                nonce_size,
                base_iv,
                external_aad,
                understood_critical_headers,
                true,
            )
        }

        /// Encrypts the payload with `encryptor`.
        pub fn encrypt(
            &mut self,
            encryptor: &dyn Encryptor,
            external_aad: Option<&[u8]>,
        ) -> Result<(), Error> {
            let context = self.encryption_context(
                encryptor.alg(),
                encryptor.kid(),
                encryptor.nonce_size(),
                encryptor.base_iv(),
                external_aad,
            )?;
            let plaintext =
                util::require_plaintext(&self.payload, concat!($msg_name, "::encrypt"))?;
            self.ciphertext = encryptor.encrypt(&context.nonce, plaintext, &context.aad)?;
            self.state = util::OperationState::Complete;
            Ok(())
        }

        /// Encrypts the payload and marks the ciphertext as detached.
        pub fn encrypt_detached(
            &mut self,
            encryptor: &dyn Encryptor,
            external_aad: Option<&[u8]>,
        ) -> Result<&[u8], Error> {
            self.encrypt(encryptor, external_aad)?;
            self.ciphertext_detached = true;
            Ok(&self.ciphertext)
        }

        /// Encrypts and encodes the message to tagged COSE bytes.
        pub fn encrypt_and_encode(
            &mut self,
            encryptor: &dyn Encryptor,
            external_aad: Option<&[u8]>,
        ) -> Result<Vec<u8>, Error> {
            self.encrypt(encryptor, external_aad)?;
            self.encode($prefix, false)
        }

        /// Encrypts with detached ciphertext and returns `(message, ciphertext)`.
        pub fn encrypt_detached_and_encode(
            &mut self,
            encryptor: &dyn Encryptor,
            external_aad: Option<&[u8]>,
        ) -> Result<(Vec<u8>, Vec<u8>), Error> {
            self.encrypt_detached(encryptor, external_aad)?;
            let encoded = self.encode($prefix, false)?;
            let ciphertext = std::mem::take(&mut self.ciphertext);
            Ok((encoded, ciphertext))
        }

        /// Decrypts the ciphertext with `encryptor`, storing the result in [`payload`](Self::payload).
        pub fn decrypt(
            &mut self,
            encryptor: &dyn Encryptor,
            external_aad: Option<&[u8]>,
        ) -> Result<&[u8], Error> {
            self.decrypt_aead_inner(encryptor, None, external_aad, true)
        }

        /// Decrypts a detached ciphertext for a decoded message.
        pub fn decrypt_detached(
            &mut self,
            encryptor: &dyn Encryptor,
            detached_ciphertext: &[u8],
            external_aad: Option<&[u8]>,
        ) -> Result<&[u8], Error> {
            self.decrypt_aead_inner(encryptor, Some(detached_ciphertext), external_aad, true)
        }

        fn decrypt_aead_inner(
            &mut self,
            encryptor: &dyn Encryptor,
            detached_ciphertext: Option<&[u8]>,
            external_aad: Option<&[u8]>,
            recheck: bool,
        ) -> Result<&[u8], Error> {
            self.state
                .require_complete(concat!($msg_name, " must be decoded before decrypting"))?;
            match (self.ciphertext_detached, detached_ciphertext) {
                (true, None) => {
                    return Err(Error::Custom(
                        concat!($msg_name, " has detached ciphertext; use decrypt_detached").into(),
                    ))
                }
                (false, Some(_)) => {
                    return Err(Error::Custom(
                        concat!($msg_name, " carries embedded ciphertext; use decrypt").into(),
                    ))
                }
                _ => {}
            }
            let context = self.prepare_decryption_inner(
                encryptor.alg(),
                encryptor.nonce_size(),
                encryptor.base_iv(),
                external_aad,
                encryptor.understood_critical_headers(),
                recheck,
            )?;
            let ct = detached_ciphertext.unwrap_or(&self.ciphertext);
            let plaintext = encryptor.decrypt(&context.nonce, ct, &context.aad)?;
            if let Some(detached) = detached_ciphertext {
                self.ciphertext.clear();
                self.ciphertext.extend_from_slice(detached);
            }
            self.payload = Some(plaintext);
            Ok(self.payload.as_deref().expect("payload was just set"))
        }

        /// Decodes and decrypts a message in one step.
        pub fn decrypt_and_decode(
            encryptor: &dyn Encryptor,
            data: &[u8],
            external_aad: Option<&[u8]>,
        ) -> Result<Self, Error> {
            let mut msg = Self::from_slice(data)?;
            msg.decrypt_aead_inner(encryptor, None, external_aad, false)?;
            Ok(msg)
        }

        /// Decodes and decrypts a detached-ciphertext message in one step.
        pub fn decrypt_detached_and_decode(
            encryptor: &dyn Encryptor,
            data: &[u8],
            detached_ciphertext: &[u8],
            external_aad: Option<&[u8]>,
        ) -> Result<Self, Error> {
            let mut msg = Self::from_slice(data)?;
            msg.decrypt_aead_inner(encryptor, Some(detached_ciphertext), external_aad, false)?;
            Ok(msg)
        }

        /// Returns the raw ciphertext (empty until encrypted/decoded).
        pub fn ciphertext(&self) -> &[u8] {
            &self.ciphertext
        }

        /// Returns true when the message carries `nil` in the ciphertext field.
        pub fn is_ciphertext_detached(&self) -> bool {
            self.ciphertext_detached
        }
    };
}

pub(crate) use {
    impl_aead_message_methods, impl_cose_encoding_methods, impl_hash_envelope_method,
    impl_single_auth_methods,
};

/// On the signing/encrypting/MACing side: writes `alg` into the protected
/// header if absent, or checks it matches when already present.
fn ensure_protected_alg(
    protected: &mut Header,
    unprotected: &mut Header,
    alg: Option<Label>,
) -> Result<(), Error> {
    let Some(alg) = alg else {
        return Ok(());
    };
    match protected.alg()? {
        Some(existing) if existing != alg => Err(Error::AlgorithmMismatch {
            declared: existing.to_string(),
            expected: alg.to_string(),
        }),
        Some(_) => Ok(()),
        None => {
            if let Some(existing) = unprotected.alg()? {
                if existing != alg {
                    return Err(Error::AlgorithmMismatch {
                        declared: existing.to_string(),
                        expected: alg.to_string(),
                    });
                }
                unprotected.remove(crate::iana::HeaderParameterAlg);
            }
            protected.set_alg(alg);
            Ok(())
        }
    }
}

/// On the verifying/decrypting side: checks the protected header's `alg`
/// matches the verifier's algorithm, when both are present.
pub(crate) fn check_protected_alg(
    protected: &Header,
    unprotected: &Header,
    alg: Option<Label>,
) -> Result<(), Error> {
    if let Some(expected) = alg {
        let existing = match protected.alg()? {
            Some(existing) => Some(existing),
            None => unprotected.alg()?,
        };
        if let Some(existing) = existing {
            if existing != expected {
                return Err(Error::AlgorithmMismatch {
                    declared: existing.to_string(),
                    expected: expected.to_string(),
                });
            }
        }
    }
    Ok(())
}

/// Checks whether a verifier key identifier matches a message key identifier.
pub(crate) fn kid_match_rank(
    message_kid: Option<&[u8]>,
    verifier_kid: Option<&[u8]>,
) -> Option<u8> {
    match (message_kid, verifier_kid) {
        (Some(message_kid), Some(verifier_kid)) if message_kid == verifier_kid => Some(0),
        (Some(_), Some(_)) => None,
        _ => Some(1),
    }
}

/// Writes `kid` into the unprotected header if absent.
fn ensure_unprotected_kid(
    protected: &Header,
    unprotected: &mut Header,
    kid: Option<&[u8]>,
) -> Result<(), Error> {
    if let Some(kid) = kid {
        if protected.kid()?.is_none() && !unprotected.contains_key(crate::iana::HeaderParameterKid)
        {
            unprotected.set_kid(kid.to_vec());
        }
    }
    Ok(())
}

/// Looks a byte-string header parameter up in the protected bucket first, then
/// the unprotected bucket (RFC 9052 §3: protected attributes take precedence).
pub(crate) fn header_bytes<'a>(
    protected: &'a Header,
    unprotected: &'a Header,
    label: i64,
) -> Result<Option<&'a [u8]>, Error> {
    match protected.get_bytes(label)? {
        Some(value) => Ok(Some(value)),
        None => unprotected.get_bytes(label),
    }
}

/// Returns the actual AEAD nonce from either a full `IV` or a `Partial IV`,
/// using explicit external-crypto parameters instead of an `Encryptor`.
pub(crate) fn nonce_from_header_values(
    protected: &Header,
    unprotected: &Header,
    nonce_size: usize,
    base_iv: Option<&[u8]>,
) -> Result<Vec<u8>, Error> {
    let iv = header_bytes(protected, unprotected, crate::iana::HeaderParameterIV)?;
    let partial_iv = header_bytes(
        protected,
        unprotected,
        crate::iana::HeaderParameterPartialIV,
    )?;
    if iv.is_some() && partial_iv.is_some() {
        return Err(Error::Custom(
            "IV and Partial IV must not both be present".into(),
        ));
    }

    if let Some(iv) = iv {
        if iv.len() != nonce_size {
            return Err(Error::Custom(format!(
                "IV size mismatch, expected {}, got {}",
                nonce_size,
                iv.len()
            )));
        }
        return Ok(iv.to_vec());
    }

    let Some(partial_iv) = partial_iv else {
        return Err(Error::Custom(
            "missing IV or Partial IV in message headers".into(),
        ));
    };
    let base_iv = base_iv.ok_or_else(|| Error::Custom("Partial IV requires a Base IV".into()))?;
    if base_iv.len() != nonce_size {
        return Err(Error::Custom(format!(
            "Base IV size mismatch, expected {}, got {}",
            nonce_size,
            base_iv.len()
        )));
    }
    if partial_iv.len() > nonce_size {
        return Err(Error::Custom(format!(
            "Partial IV size mismatch, expected at most {}, got {}",
            nonce_size,
            partial_iv.len()
        )));
    }

    let mut nonce = vec![0; nonce_size];
    nonce[nonce_size - partial_iv.len()..].copy_from_slice(partial_iv);
    for (byte, base) in nonce.iter_mut().zip(base_iv) {
        *byte ^= *base;
    }
    Ok(nonce)
}
