use libc::{
    c_char,
    c_int,
    c_void,
};

use sequoia_openpgp as openpgp;
use openpgp::{
    Cert,
    cert::{
        Preferences,
        amalgamation::ValidAmalgamation,
    },
    packet::{
        Key,
        key::{
            PublicParts,
            UnspecifiedParts,
            SecretParts,
            UnspecifiedRole,
        },
    },
    serialize::stream::*,
    types::{
        AEADAlgorithm,
        Features,
        HashAlgorithm,
        PublicKeyAlgorithm,
        SymmetricAlgorithm,
    },
};

use crate::{
    RnpContext,
    RnpResult,
    RnpInput,
    RnpOutput,
    RnpPasswordFor,
    armor::CrLfWriter,
    conversions::FromRnpId,
    gpg,
    key::RnpKey,
    error::*,
    flags::*,
    op_sign::check_signing_key,
    policy::{
        check_pkesk_symmetric_algorithm,
        signing_hash_algo,
    },
};

pub struct RnpOpEncrypt<'a> {
    ctx: &'a mut RnpContext,
    input: &'a mut RnpInput,
    output: &'a mut RnpOutput<'a>,
    recipients: Vec<(Features, Key<UnspecifiedParts, UnspecifiedRole>)>,
    signers: Vec<Key<SecretParts, UnspecifiedRole>>,
    agent_signers: Vec<(Option<Cert>, Key<PublicParts, UnspecifiedRole>)>,
    cipher: Option<SymmetricAlgorithm>,
    hash: Option<HashAlgorithm>,
    armor: bool,
    /// Disables wrapping data in a Literal Data Packet.
    no_wrap: bool,
}

impl RnpOpEncrypt<'_> {
    /// Returns whether we have registered signers.
    fn have_signers(&self) -> bool {
        ! self.signers.is_empty() && ! self.agent_signers.is_empty()
    }
}

/// Returns whether the algorithm is one of the ML-KEM composites of
/// RFC 9980 (Section 2.1, Table 2).
fn is_post_quantum_kem(algo: PublicKeyAlgorithm) -> bool {
    matches!(algo,
             PublicKeyAlgorithm::MLKEM768_X25519
             | PublicKeyAlgorithm::MLKEM1024_X448)
}

/// Returns whether Sequoia's `Encryptor` will use SEIPDv2 with v6
/// PKESK packets for these recipients.
///
/// We set no AEAD algorithm, so the `Encryptor` uses SEIPDv2 with v6
/// PKESK packets if every recipient supports SEIPDv2 according to its
/// features, and SEIPDv1 with v3 PKESK packets otherwise.  This
/// mirrors `Encryptor::build`, and the tests make sure that the two
/// agree.
fn uses_seipdv2(recipients: &[(Features, Key<UnspecifiedParts,
                                             UnspecifiedRole>)])
                -> bool
{
    ! recipients.is_empty()
        && recipients.iter().all(|(f, _)| f.supports_seipdv2())
}

/// Checks that we can encrypt to the recipients using the symmetric
/// algorithm in a way that RFC 9980 allows and Sequoia can do.
///
/// Both checks are about SEIPDv1 with v3 PKESK packets, which Sequoia
/// uses if one of the recipients does not support SEIPDv2:
///
///   - With a v3 PKESK packet for an ML-KEM composite, the symmetric
///     algorithm must be AES-128, AES-192, or AES-256 (RFC 9980,
///     Section 4.3.1).  Like RNP, we refuse to encrypt otherwise,
///     with `RNP_ERROR_BAD_PARAMETERS`: RNP returns
///     `RNP_ERROR_ENCRYPT_FAILED`, which is missing from our and
///     Thunderbird's table of error codes, where its value means
///     `RNP_ERROR_RNG`.
///
///   - Sequoia does not write v3 PKESK packets for ML-KEM-1024+X448,
///     although RFC 9980 allows them.  We refuse to encrypt with
///     `RNP_ERROR_NOT_SUPPORTED` before anything is written.
///
/// Neither check constrains any other algorithm.
fn check_recipients(recipients: &[(Features, Key<UnspecifiedParts,
                                                 UnspecifiedRole>)],
                    cipher: SymmetricAlgorithm)
                    -> openpgp::Result<()>
{
    if uses_seipdv2(recipients) {
        return Ok(());
    }

    for (_, key) in recipients {
        if key.pk_algo() == PublicKeyAlgorithm::MLKEM1024_X448 {
            global_warn!("cannot encrypt to {:X} using {} with SEIPDv1: \
                          another recipient does not support SEIPDv2",
                         key.fingerprint(), key.pk_algo());
            return Err(Error::NotSupported.into());
        }

        if let Err(e) =
            check_pkesk_symmetric_algorithm(3, key.pk_algo(), Some(cipher))
        {
            global_warn!("cannot encrypt to {:X}: {}",
                         key.fingerprint(), e);
            return Err(Error::BadParameters.into());
        }
    }

    Ok(())
}

#[no_mangle] pub unsafe extern "C"
fn rnp_op_encrypt_create<'a>(op: *mut *mut RnpOpEncrypt<'a>,
                             ctx: *mut RnpContext,
                             input: *mut RnpInput,
                             output: *mut RnpOutput<'a>)
                             -> RnpResult
{
    rnp_function!(rnp_op_encrypt_create, crate::TRACE);
    let op = assert_ptr_mut!(op);
    let ctx = assert_ptr_mut!(ctx);
    let input = assert_ptr_mut!(input);
    let output = assert_ptr_mut!(output);

    *op = Box::into_raw(Box::new(RnpOpEncrypt {
        ctx,
        input,
        output,
        recipients: Vec::new(),
        signers: Vec::new(),
        agent_signers: Vec::new(),
        cipher: None,
        hash: None,
        armor: false,
        no_wrap: false,
    }));
    rnp_success!()
}

#[no_mangle] pub unsafe extern "C"
fn rnp_op_encrypt_destroy(op: *mut RnpOpEncrypt) -> RnpResult {
    rnp_function!(rnp_op_encrypt_destroy, crate::TRACE);
    arg!(op);

    if ! op.is_null() {
        drop(Box::from_raw(op));
    }
    rnp_success!()
}


#[no_mangle] pub unsafe extern "C"
fn rnp_op_encrypt_execute(op: *mut RnpOpEncrypt) -> RnpResult {
    rnp_function!(rnp_op_encrypt_execute, crate::TRACE);
    let op = assert_ptr_mut!(op);

    fn f(op: &mut RnpOpEncrypt) -> openpgp::Result<()> {
        // Currently, Thunderbird uses the RFC 1847 Encapsulation
        // method.  We detect that, and transparently replace it with
        // the combined method.
        let cached_plaintext = if op.have_signers()
        {
            // This is already a combined operation, therefore we
            // create signatures over existing signatures.
            // Undoing the encapsulation would change semantics.
            None
        } else if let Ok(Some((plaintext, issuers))) =
            op.ctx.plaintext_cache.get(&op.input)
        {
            t!("Plaintext cache hit, attempting recombination");
            let mut issuer_keys = Vec::new();
            for issuer in &issuers {
                if let Some(key) = op.ctx.cert(&issuer.clone().into())
                    .and_then(|cert| {
                        cert.keys().key_handle(issuer.clone()).nth(0)
                            .and_then(|ka| {
                                ka.key().clone().parts_into_secret().ok()
                            })
                    })
                {
                    issuer_keys.push(key);
                }
            }

            // Did we find all keys that previously did the signing?
            if issuer_keys.len() == issuers.len() {
                t!("Recombination successful");
                op.signers = issuer_keys;
                Some(plaintext)
            } else {
                None
            }
        } else {
            None
        };

        let message = if op.armor {
            // Like RNP, end the lines of the armor with CRLF.
            Armorer::new(Message::new(CrLfWriter::new(&mut op.output)))
                .build()?
        } else {
            Message::new(&mut op.output)
        };

        // Encrypt the message.
        let cipher = op.cipher.unwrap_or_default();
        check_recipients(&op.recipients, cipher)?;
        let mut message =
            Encryptor::for_recipients(
                message,
                op.recipients.iter()
                    .map(|(f, k)| Recipient::new(f.clone(), k.key_handle(), k)))
            .symmetric_algo(cipher)
            .build()?;

        // XXX: Pad the message if we implemented SEIPDv2 and the
        // padding packet.

        let hash = signing_hash_algo(
            op.hash.unwrap_or_default(),
            op.signers.iter().map(|k| k.pk_algo())
                .chain(op.agent_signers.iter().map(|(_, k)| k.pk_algo())));

        // Maybe sign the message.
        if let Some(key) = op.signers.pop() {
            let s =
                op.ctx.decrypt_key_for(None, key, RnpPasswordFor::Sign)?
                .into_keypair()?;
            let mut signer = Signer::new(message, s)?
                .hash_algo(hash)?;
            for key in op.signers.drain(..) {
                let s =
                    op.ctx.decrypt_key_for(None, key, RnpPasswordFor::Sign)?
                    .into_keypair()?;
                signer = signer.add_signer(s)?;
            }

            for (cert, key) in &op.agent_signers {
                let s = gpg::agent_keypair(&*op.ctx.policy(), &cert, &key)?;
                signer = signer.add_signer(s)?;
            }

            for (_, r) in &op.recipients {
                if let Some(key) = op.ctx.cert_by_subkey_fp(&r.fingerprint()) {
                    signer = signer.add_intended_recipient(&key);
                }
            }
            message = signer.build()?;
        } else if let Some((cert, key)) = op.agent_signers.get(0) {
            let s = gpg::agent_keypair(&*op.ctx.policy(), &cert, &key)?;
            let mut signer = Signer::new(message, s)?
                .hash_algo(hash)?;

            for (cert, key) in &op.agent_signers[1..] {
                let s = gpg::agent_keypair(&*op.ctx.policy(), &cert, &key)?;
                signer = signer.add_signer(s)?;
            }

            for (_, r) in &op.recipients {
                if let Some(key) = op.ctx.cert_by_subkey_fp(&r.fingerprint()) {
                    signer = signer.add_intended_recipient(&key);
                }
            }
            message = signer.build()?;
        }

        if op.no_wrap {
            // This implicitly disables our recombination workaround
            // because this is RNP's native way to support the
            // combined method when GnuPG is used to literal wrap and
            // sign the data.
            t!("Literal data wrapping disabled, encrypting as-is.");
            std::io::copy(op.input, &mut message)?;
        } else {
            // Literal wrapping.
            message = LiteralWriter::new(message).build()?;
            if let Some(mut plaintext) = cached_plaintext {
                // Create a combined message over the original plaintext.
                std::io::copy(&mut plaintext, &mut message)?;
            } else {
                std::io::copy(op.input, &mut message)?;
            }
        }
        message.finalize()?;

        Ok(())
    }

    rnp_return!(f(op))
}

#[no_mangle] pub unsafe extern "C"
fn rnp_op_encrypt_add_recipient(op: *mut RnpOpEncrypt,
                                key: *const RnpKey)
                                -> RnpResult {
    rnp_function!(rnp_op_encrypt_add_recipient, crate::TRACE);
    let op = assert_ptr_mut!(op);
    let key = assert_ptr_ref!(key);
    t!("Adding encryption-capable (sub)keys from {:X}", key.fingerprint());

    // Try to locate encryption-capable subkeys.
    let mut keys = Vec::new();
    if let Some(cert) = key.try_cert() {
        for ka in cert.keys().with_policy(&*op.ctx.policy(), None)
            .for_transport_encryption()
            .for_storage_encryption()
            .revoked(false)
            .supported()
            .alive()
        {
            keys.push(
                (ka.valid_cert().features().unwrap_or_else(Features::empty),
                 ka.key().clone().parts_into_unspecified()));
        }
    }

    // A message is not post-quantum secure unless all keys it is
    // encrypted to are post-quantum keys (RFC 9980, Sections 3.1 and
    // 8.1).  So if the certificate has a usable post-quantum
    // encryption key, we encrypt only to its post-quantum encryption
    // keys.  RNP does that if rnp_op_encrypt_prefer_pqc_enc_subkey
    // was called; we always do.
    if keys.iter().any(|(_, k)| is_post_quantum_kem(k.pk_algo())) {
        keys.retain(|(_, k)| {
            let pq = is_post_quantum_kem(k.pk_algo());
            if ! pq {
                t!("Not adding (sub)key {:X}: the certificate has \
                    a post-quantum encryption key", k.fingerprint());
            }
            pq
        });
    }

    if keys.is_empty() {
        t!("Found no encryption-capable (sub)keys, adding primary key {:X}",
           key.fingerprint());
        rnp_return_status!(RNP_ERROR_KEY_NOT_FOUND);
    }

    for (features, k) in keys {
        t!("Adding (sub)key {:X}", k.fingerprint());
        op.recipients.push((features, k));
    }

    rnp_success!()
}

/// Makes the operation prefer post-quantum encryption subkeys.
///
/// RNP's experimental interface has this function.  We always encrypt
/// only to the post-quantum encryption keys of a certificate that has
/// usable ones (see `rnp_op_encrypt_add_recipient`), so this changes
/// nothing.
#[no_mangle] pub unsafe extern "C"
fn rnp_op_encrypt_prefer_pqc_enc_subkey(op: *mut RnpOpEncrypt)
                                        -> RnpResult {
    rnp_function!(rnp_op_encrypt_prefer_pqc_enc_subkey, crate::TRACE);
    let _ = assert_ptr_mut!(op);
    rnp_success!()
}

#[no_mangle] pub unsafe extern "C"
fn rnp_op_encrypt_add_signature(op: *mut RnpOpEncrypt,
                                key: *const RnpKey,
                                sig: *mut *mut c_void)
                                -> RnpResult {
    rnp_function!(rnp_op_encrypt_add_signature, crate::TRACE);
    use std::ops::Deref;
    let op = assert_ptr_mut!(op);
    let key = assert_ptr_ref!(key);
    arg!(sig);
    if ! sig.is_null() {
        warn!("changing signature parameters not implemented");
        rnp_return_status!(RNP_ERROR_NOT_IMPLEMENTED);
    }
    if let Err(e) = check_signing_key(key) {
        warn!("not signing with {:X}: {}", key.fingerprint(), e);
        rnp_return_status!(RNP_ERROR_NO_SUITABLE_KEY);
    }

    rnp_return_status!(if let Ok(k) = key.deref().clone().parts_into_secret() {
        op.signers.push(k);
        RNP_SUCCESS
    } else if (*key.ctx).certs.key_on_agent(key.deref()) {
        let cert = key.try_cert().map(|c| c.deref().clone());
        let key = key.deref().clone().parts_into_public();
        op.agent_signers.push((cert, key));
        RNP_SUCCESS
    } else {
        RNP_ERROR_NO_SUITABLE_KEY
    })
}

#[no_mangle] pub unsafe extern "C"
fn rnp_op_encrypt_set_armor(op: *mut RnpOpEncrypt,
                            armored: bool)
                            -> RnpResult {
    rnp_function!(rnp_op_encrypt_set_armor, crate::TRACE);
    let op = assert_ptr_mut!(op);
    arg!(armored);
    op.armor = armored;
    rnp_success!()
}

#[no_mangle] pub unsafe extern "C"
fn rnp_op_encrypt_set_cipher(op: *mut RnpOpEncrypt,
                             cipher: *const c_char)
                             -> RnpResult {
    rnp_function!(rnp_op_encrypt_set_cipher, crate::TRACE);
    let op = assert_ptr_mut!(op);
    let cipher = assert_str!(cipher);
    (*op).cipher = Some(rnp_try!(SymmetricAlgorithm::from_rnp_id(cipher)));
    rnp_success!()
}

#[no_mangle] pub unsafe extern "C"
fn rnp_op_encrypt_set_aead(op: *mut RnpOpEncrypt,
                           algo: *const c_char)
                           -> RnpResult {
    rnp_function!(rnp_op_encrypt_set_aead, crate::TRACE);
    let _ = assert_ptr_mut!(op);
    let algo = assert_str!(algo);
    let aead = rnp_try!(Option::<AEADAlgorithm>::from_rnp_id(algo));

    rnp_return_status!(match aead {
        None => RNP_SUCCESS,
        Some(_) => RNP_ERROR_NOT_SUPPORTED,
    })
}

#[no_mangle] pub unsafe extern "C"
fn rnp_op_encrypt_set_aead_bits(op: *mut RnpOpEncrypt,
                                encoded_bits: c_int)
                                -> RnpResult {
    rnp_function!(rnp_op_encrypt_set_aead_bits, crate::TRACE);
    let _ = assert_ptr_mut!(op);
    arg!(encoded_bits);

    // This sets the chunk size using the OpenPGP wire encoding.
    rnp_return_status!(if (0..=16).contains(&encoded_bits) {
        // Range is okay, we just don't do anything.
        RNP_SUCCESS
    } else {
        RNP_ERROR_BAD_PARAMETERS
    })
}

#[no_mangle] pub unsafe extern "C"
fn rnp_op_encrypt_set_hash(op: *mut RnpOpEncrypt,
                           hash: *const c_char)
                           -> RnpResult {
    rnp_function!(rnp_op_encrypt_set_hash, crate::TRACE);
    let op = assert_ptr_mut!(op);
    let hash = assert_str!(hash);
    (*op).hash = Some(rnp_try!(HashAlgorithm::from_rnp_id(hash)));
    rnp_success!()
}

#[no_mangle] pub unsafe extern "C"
fn rnp_op_encrypt_set_flags(op: *mut RnpOpEncrypt,
                            flags: RnpEncryptFlags)
                            -> RnpResult {
    rnp_function!(rnp_op_encrypt_set_flags, crate::TRACE);
    let op = assert_ptr_mut!(op);
    arg!(flags);

    if flags & RNP_ENCRYPT_NOWRAP > 0 {
        t!("Disabling literal data wrapping.");
        op.no_wrap = true;
    } else {
        t!("Enabling literal data wrapping (the default).");
        op.no_wrap = false;
    }

    rnp_success!()
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::ffi::CString;
    use std::ptr::null_mut;

    use super::*;
    use libc::c_char;

    use crate::rnp_ffi_create;
    use crate::io::RnpInput;
    use crate::import::rnp_import_keys;
    use crate::key::*;
    use crate::rnp_output_to_memory;
    use crate::rnp_output_memory_get_buf;
    use crate::rnp_input_from_memory;
    use crate::rnp_input_destroy;
    use crate::rnp_output_destroy;
    use crate::rnp_ffi_destroy;

    const RNP_SUCCESS: u32 = crate::error::RNP_SUCCESS.as_u32();

    use openpgp::{
        Cert,
        crypto::SessionKey,
        packet::prelude::*,
        parse::{
            Parse,
            stream::*,
        },
        serialize::SerializeInto,
    };

    macro_rules! rnp_try {
        ($e: expr) => {{
            let r = unsafe { $e };
            assert_eq!(r, RNP_SUCCESS);
        }}
    }

    #[test]
    fn encrypt_no_wrap() -> openpgp::Result<()> {
        let (key, _) =
            openpgp::cert::CertBuilder::general_purpose(Some("uid"))
            .generate()?;

        let cert = key.to_vec()?;

        let mut ctx: *mut RnpContext = std::ptr::null_mut();
        rnp_try!(rnp_ffi_create(
            &mut ctx as *mut *mut _,
            b"GPG\x00".as_ptr() as *const c_char,
            b"GPG\x00".as_ptr() as *const c_char));

        let mut input: *mut RnpInput = std::ptr::null_mut();
        rnp_try!(rnp_input_from_memory(
            &mut input as *mut *mut _,
            cert.as_ptr(), cert.len(), false));

        // And load the certificate.
        rnp_try!(rnp_import_keys(
            ctx, input,
            RNP_LOAD_SAVE_PUBLIC_KEYS
                | RNP_LOAD_SAVE_SECRET_KEYS,
            std::ptr::null_mut() as *mut *mut _));

        rnp_try!(rnp_input_destroy(input));

        // Manually wrap a message.
        const MESSAGE: &[u8] = b"Hello World :)";
        let mut wrapped = Vec::new();
        let mut message =
            LiteralWriter::new(Message::new(&mut wrapped)).build()?;
        message.write_all(&MESSAGE)?;
        message.finalize()?;

        // Now encrypt it.
        let mut input: *mut RnpInput = std::ptr::null_mut();
        rnp_try!(rnp_input_from_memory(
            &mut input as *mut *mut _,
            wrapped.as_ptr(), wrapped.len(), false));

        let mut output: *mut RnpOutput = std::ptr::null_mut();
        rnp_try!(rnp_output_to_memory(&mut output as *mut *mut _, 0));

        let mut op = null_mut();
        rnp_try!(rnp_op_encrypt_create(&mut op as *mut _, ctx, input, output));
        rnp_try!(rnp_op_encrypt_set_flags(op, RNP_ENCRYPT_NOWRAP));

        let fp = CString::new(key.fingerprint().to_string())?;
        let mut recipient = null_mut();
        rnp_try!(rnp_locate_key(ctx, b"fingerprint\0".as_ptr() as *const _,
                                fp.as_ptr(), &mut recipient as *mut _));

        rnp_try!(rnp_op_encrypt_add_recipient(op, recipient));

        rnp_try!(rnp_op_encrypt_execute(op));

        let mut buf: *mut u8 = std::ptr::null_mut();
        let mut len: libc::size_t = 0;
        rnp_try!(rnp_output_memory_get_buf(
            output,
            &mut buf as *mut *mut _,
            &mut len as *mut _,
            false));
        let ciphertext = unsafe {
            std::slice::from_raw_parts(buf, len)
        };

        // Decrypt it.
        struct Helper {
            key: openpgp::Cert,
        }
        impl VerificationHelper for Helper {
            fn get_certs(&mut self, _ids: &[openpgp::KeyHandle]) -> openpgp::Result<Vec<Cert>> {
                Ok(Vec::new())
            }
            fn check(&mut self, _structure: MessageStructure) -> openpgp::Result<()> {
                Ok(())
            }
        }
        impl DecryptionHelper for Helper {
            fn decrypt(&mut self, pkesks: &[PKESK], skesks: &[SKESK],
                       _sym_algo: Option<SymmetricAlgorithm>,
                       decrypt: &mut dyn FnMut(Option<SymmetricAlgorithm>, &SessionKey) -> bool)
                       -> openpgp::Result<Option<Cert>>
            {
                assert_eq!(pkesks.len(), 1);
                assert_eq!(skesks.len(), 0);
                let mut key =
                    self.key.keys().secret().key_handle(pkesks[0].recipient().unwrap())
                    .next().unwrap().key().clone().into_keypair()?;
                pkesks[0].decrypt(&mut key, None)
                    .map(|(algo, session_key)| decrypt(algo, &session_key));
                Ok(None)
            }
        }

        let p = openpgp::policy::StandardPolicy::new();
        let h = Helper { key, };
        let mut v = DecryptorBuilder::from_bytes(ciphertext)?
            .with_policy(&p, None, h)?;

        let mut content = Vec::new();
        v.read_to_end(&mut content)?;
        assert_eq!(&content, MESSAGE);

        rnp_try!(rnp_key_handle_destroy(recipient));
        rnp_try!(rnp_input_destroy(input));
        rnp_try!(rnp_output_destroy(output));
        rnp_try!(rnp_ffi_destroy(ctx));

        Ok(())
    }

    use openpgp::{
        Fingerprint,
        PacketPile,
        cert::{
            CertBuilder,
            SubkeyBuilder,
            SubkeyRevocationBuilder,
        },
        packet::key::{
            Key4,
            Key6,
            SubordinateRole,
        },
        types::{
            KeyFlags,
            ReasonForRevocation,
        },
    };

    use crate::{
        op_verify::tests::{
            ctx_with_certs,
            execute,
        },
        testdata::{
            key_version_binding::dummy_public_key,
            rfc9980,
        },
    };

    const OK: RnpResult = RNP_SUCCESS;

    /// Returns the handle of the key with the given fingerprint.
    fn locate(ctx: *mut RnpContext, fp: &Fingerprint) -> *mut RnpKey {
        let fp = CString::new(fp.to_hex()).unwrap();
        let mut key: *mut RnpKey = null_mut();
        rnp_try!(rnp_locate_key(ctx,
                                b"fingerprint\x00".as_ptr() as *const c_char,
                                fp.as_ptr(),
                                &mut key as *mut *mut _));
        assert!(! key.is_null());
        key
    }

    /// Encrypts `rfc9980::SIGNED_DATA` to the given keys through RNP's
    /// interface, as Thunderbird does.
    ///
    /// If `prefer_pq` is set, calls
    /// rnp_op_encrypt_prefer_pqc_enc_subkey first.  If `cipher` is
    /// given, sets it.  Returns what the first call that failed
    /// returned, or `OK`, and the output.
    fn encrypt(ctx: *mut RnpContext, recipients: &[*mut RnpKey],
               cipher: Option<&str>, prefer_pq: bool)
               -> (RnpResult, Vec<u8>)
    {
        let data = rfc9980::SIGNED_DATA;
        let mut input: *mut RnpInput = null_mut();
        rnp_try!(rnp_input_from_memory(&mut input as *mut *mut _,
                                       data.as_ptr(), data.len(), false));
        let mut output: *mut RnpOutput = null_mut();
        rnp_try!(rnp_output_to_memory(&mut output as *mut *mut _, 0));
        let mut op: *mut RnpOpEncrypt = null_mut();
        rnp_try!(rnp_op_encrypt_create(&mut op as *mut *mut _,
                                       ctx, input, output));
        let cipher = cipher.map(|c| CString::new(c).unwrap());

        let status = (|| {
            let check = |r: RnpResult| if r == OK { Ok(()) } else { Err(r) };
            if prefer_pq {
                check(unsafe { rnp_op_encrypt_prefer_pqc_enc_subkey(op) })?;
            }
            for recipient in recipients {
                check(unsafe { rnp_op_encrypt_add_recipient(op, *recipient) })?;
            }
            if let Some(cipher) = &cipher {
                check(unsafe { rnp_op_encrypt_set_cipher(op, cipher.as_ptr()) })?;
            }
            check(unsafe { rnp_op_encrypt_execute(op) })
        })().err().unwrap_or(OK);
        rnp_try!(rnp_op_encrypt_destroy(op));

        let mut buf: *mut u8 = null_mut();
        let mut len: libc::size_t = 0;
        rnp_try!(rnp_output_memory_get_buf(
            output, &mut buf as *mut *mut _, &mut len as *mut _, false));
        let data = if len == 0 {
            Vec::new()
        } else {
            unsafe { std::slice::from_raw_parts(buf, len) }.to_vec()
        };
        rnp_try!(rnp_output_destroy(output));
        rnp_try!(rnp_input_destroy(input));
        (status, data)
    }

    /// The encryption layer of a message: for each PKESK packet its
    /// version, its algorithm, and the recipient it names (a key ID
    /// or a fingerprint in hex), and the version of the SEIPD packet.
    #[derive(Debug, PartialEq, Eq)]
    struct Layer {
        pkesks: Vec<(u8, PublicKeyAlgorithm, String)>,
        seipd: u8,
    }

    /// Returns the encryption layer of a message.
    fn layer(message: &[u8]) -> openpgp::Result<Layer> {
        let mut pkesks = Vec::new();
        let mut seipd = Vec::new();
        for p in PacketPile::from_bytes(message)?.into_children() {
            match p {
                Packet::PKESK(PKESK::V3(p)) =>
                    pkesks.push((3, p.pk_algo(),
                                 p.recipient().expect("named").to_hex())),
                Packet::PKESK(PKESK::V6(p)) =>
                    pkesks.push((6, p.pk_algo(),
                                 p.recipient().expect("named").to_hex())),
                Packet::SEIP(p) => seipd.push(p.version()),
                p => panic!("unexpected packet: {:?}", p),
            }
        }
        assert_eq!(seipd.len(), 1, "one SEIPD packet");
        Ok(Layer { pkesks, seipd: seipd[0] })
    }

    /// The PKESK packet we expect for the key: v6 with its
    /// fingerprint, or v3 with its key ID.
    fn pkesk_for(version: u8, key: &Key<PublicParts, UnspecifiedRole>)
                 -> (u8, PublicKeyAlgorithm, String)
    {
        let handle = if version == 6 {
            key.fingerprint().to_hex()
        } else {
            key.keyid().to_hex()
        };
        (version, key.pk_algo(), handle)
    }

    /// Decrypts the message using Sequoia and the standard policy,
    /// and returns the symmetric algorithm, if the PKESK packet names
    /// one, and the content.
    fn decrypt(message: &[u8], tsk: &Cert)
               -> openpgp::Result<(Option<SymmetricAlgorithm>, Vec<u8>)>
    {
        struct H<'a> {
            tsk: &'a Cert,
            algo: Option<Option<SymmetricAlgorithm>>,
        }
        impl VerificationHelper for H<'_> {
            fn get_certs(&mut self, _: &[openpgp::KeyHandle])
                         -> openpgp::Result<Vec<Cert>> {
                Ok(Vec::new())
            }
            fn check(&mut self, _: MessageStructure) -> openpgp::Result<()> {
                Ok(())
            }
        }
        impl DecryptionHelper for H<'_> {
            fn decrypt(&mut self, pkesks: &[PKESK], _: &[SKESK],
                       sym_algo: Option<SymmetricAlgorithm>,
                       decrypt: &mut dyn FnMut(Option<SymmetricAlgorithm>,
                                               &SessionKey) -> bool)
                       -> openpgp::Result<Option<Cert>>
            {
                for ka in self.tsk.keys().secret() {
                    let mut keypair = ka.key().clone().into_keypair()?;
                    for pkesk in pkesks {
                        if pkesk.recipient().map(|r| r.aliases(ka.key().key_handle()))
                            != Some(true)
                        {
                            continue;
                        }
                        if let Some((algo, sk)) =
                            pkesk.decrypt(&mut keypair, sym_algo)
                        {
                            if decrypt(algo, &sk) {
                                self.algo = Some(algo);
                                return Ok(None);
                            }
                        }
                    }
                }
                Err(anyhow::anyhow!("cannot decrypt"))
            }
        }

        let p = openpgp::policy::StandardPolicy::new();
        let mut v = DecryptorBuilder::from_bytes(message)?
            .with_policy(&p, None, H { tsk, algo: None })?;
        let mut content = Vec::new();
        v.read_to_end(&mut content)?;
        let algo = v.into_helper().algo.expect("decrypted");
        Ok((algo, content))
    }

    /// Checks that the message decrypts through RNP's interface with
    /// the key alone, and using Sequoia, and returns the symmetric
    /// algorithm of the PKESK packet, if it names one.
    fn check_decrypts(message: &[u8], tsk: &Cert, what: &str)
                      -> Option<SymmetricAlgorithm>
    {
        let ctx = ctx_with_certs(&[tsk]);
        let outcome = execute(ctx, message, None, None);
        assert_eq!(outcome.status, OK, "{}: rnp_op_verify_execute", what);
        assert_eq!(outcome.output, rfc9980::SIGNED_DATA, "{}", what);
        rnp_try!(rnp_ffi_destroy(ctx));

        let (algo, content) = decrypt(message, tsk)
            .unwrap_or_else(|e| panic!("{}: {}", what, e));
        assert_eq!(content, rfc9980::SIGNED_DATA, "{}", what);
        algo
    }

    /// Returns the encryption keys of the certificate.
    fn encryption_keys(cert: &Cert) -> Vec<Key<PublicParts, UnspecifiedRole>> {
        let p = crate::policy::OctopusPolicy::default();
        cert.keys().with_policy(&p, None).for_transport_encryption()
            .map(|ka| ka.key().clone().role_into_unspecified())
            .collect()
    }

    /// Encrypts to the keys of RFC 9980, Appendix A, naming the
    /// subkey as Thunderbird does, and the primary key.
    ///
    /// The keys of Appendix A advertise SEIPDv2, so the message has
    /// one v6 PKESK packet for the subkey and a v2 SEIPD packet, also
    /// for the v4 key of A.2.1 (as in A.2.4).
    ///
    /// Encrypting requires a cryptographic backend that supports the
    /// algorithm.  Without it, rnp_op_encrypt_add_recipient finds no
    /// key to encrypt to (F97 of the project's status).
    #[test]
    fn rfc9980_encrypt() -> openpgp::Result<()> {
        let mut encrypted_to = Vec::new();
        let mut refused = Vec::new();
        for v in rfc9980::VECTORS {
            let tsk = Cert::from_bytes(v.tsk)?;
            let subkey = tsk.keys().subkeys().next().unwrap().key()
                .clone().parts_into_public().role_into_unspecified();
            let algo = subkey.pk_algo();
            assert_eq!(u8::from(algo), v.subkey.algo);
            let supported = algo.is_supported();
            if let Some(has) = rfc9980::backend_has_rfc9980() {
                assert_eq!(supported, has, "{}", v.section);
            }

            let ctx = ctx_with_certs(&[&tsk]);
            for named in [subkey.fingerprint(), tsk.fingerprint()] {
                let what = format!("{} {}, naming {}", v.section, algo, named);
                let key = locate(ctx, &named);
                let (status, output) = encrypt(ctx, &[key], None, false);
                rnp_try!(rnp_key_handle_destroy(key));

                if ! supported {
                    assert_eq!(status, RNP_ERROR_KEY_NOT_FOUND.as_u32(),
                               "{}", what);
                    assert!(output.is_empty(), "{}", what);
                    continue;
                }

                assert_eq!(status, OK, "{}", what);
                assert_eq!(layer(&output)?, Layer {
                    pkesks: vec![pkesk_for(6, &subkey)],
                    seipd: 2,
                }, "{}", what);
                assert_eq!(check_decrypts(&output, &tsk, &what), None,
                           "{}: a v6 PKESK names no cipher", what);
            }
            rnp_try!(rnp_ffi_destroy(ctx));

            if supported {
                encrypted_to.push(v.section);
            } else {
                refused.push(v.section);
            }
        }

        // Make sure that we tested what we meant to test.
        eprintln!("encrypted to: {:?}, refused: {:?}", encrypted_to, refused);
        assert_eq!(encrypted_to.len() + refused.len(), 7);
        match rfc9980::backend_has_rfc9980() {
            Some(true) => assert_eq!(encrypted_to.len(), 7),
            Some(false) => assert_eq!(refused.len(), 7),
            None => if openpgp::crypto::backend().starts_with("Nettle") {
                assert_eq!(refused.len(), 7);
            },
        }
        Ok(())
    }

    /// Returns a v4 or v6 certificate with secret keys: a primary key
    /// for signing and certification, a user ID, and a classic
    /// encryption subkey, advertising the given features.
    fn classic_cert(version: u8, userid: &str, features: Features)
                    -> openpgp::Result<Cert>
    {
        let profile = if version == 6 {
            openpgp::Profile::RFC9580
        } else {
            openpgp::Profile::RFC4880
        };
        let (cert, _) = CertBuilder::new()
            .add_userid(userid)
            .add_transport_encryption_subkey()
            .set_profile(profile)?
            .set_features(features)?
            .generate()?;
        assert_eq!(cert.primary_key().key().version(), version);
        Ok(cert)
    }

    /// Adds the key to the certificate as a subkey for encryption.
    fn add_encryption_subkey(cert: Cert,
                             key: Key<SecretParts, SubordinateRole>)
                             -> openpgp::Result<Cert>
    {
        let signer = cert.primary_key().key().clone()
            .parts_into_secret()?.into_keypair()?;
        SubkeyBuilder::new(
            cert.with_policy(crate::NP, None)?, key,
            KeyFlags::empty()
                .set_transport_encryption()
                .set_storage_encryption())?
            .set_primary_key_signer(signer)
            .attach_cert()
    }

    /// Revokes the subkey.
    fn revoke_subkey(cert: Cert, subkey: &Fingerprint)
                     -> openpgp::Result<Cert>
    {
        let mut signer = cert.primary_key().key().clone()
            .parts_into_secret()?.into_keypair()?;
        let key = cert.keys().subkeys().key_handle(subkey.clone())
            .next().unwrap().key().clone();
        let sig = SubkeyRevocationBuilder::new()
            .set_reason_for_revocation(ReasonForRevocation::KeyRetired,
                                       b"retired")?
            .build(&mut signer, &cert, &key, None)?;
        Ok(cert.insert_packets(sig)?.0)
    }

    /// Encrypts to the certificate naming each of its keys, with and
    /// without rnp_op_encrypt_prefer_pqc_enc_subkey, and checks that
    /// the message is encrypted to `expected`, and that `tsk` can
    /// decrypt it.
    fn check_recipients_of(tsk: &Cert,
                           expected: &[Key<PublicParts, UnspecifiedRole>],
                           what: &str)
                           -> openpgp::Result<()>
    {
        let ctx = ctx_with_certs(&[tsk]);
        for named in tsk.keys().map(|ka| ka.key().fingerprint()) {
            for prefer_pq in [false, true] {
                let what = format!("{}, naming {}, prefer: {}",
                                   what, named, prefer_pq);
                let key = locate(ctx, &named);
                let (status, output) = encrypt(ctx, &[key], None, prefer_pq);
                rnp_try!(rnp_key_handle_destroy(key));
                assert_eq!(status, OK, "{}", what);

                let mut got = layer(&output)?;
                got.pkesks.sort();
                let mut pkesks = expected.iter()
                    .map(|k| pkesk_for(6, k)).collect::<Vec<_>>();
                pkesks.sort();
                assert_eq!(got, Layer { pkesks, seipd: 2 }, "{}", what);
                check_decrypts(&output, tsk, &what);
            }
        }
        rnp_try!(rnp_ffi_destroy(ctx));
        Ok(())
    }

    /// If a certificate has a usable post-quantum encryption key, we
    /// encrypt only to its post-quantum encryption keys, whichever key
    /// the caller names, with or without
    /// rnp_op_encrypt_prefer_pqc_enc_subkey (answer 5b of the
    /// project's design questions; RFC 9980, Sections 3.1 and 8.1).
    /// Otherwise we encrypt to all its encryption keys, as before.
    ///
    /// Generating the keys requires a cryptographic backend that
    /// supports the algorithms.
    #[test]
    fn rfc9980_encrypt_to_post_quantum_keys_only() -> openpgp::Result<()> {
        if ! PublicKeyAlgorithm::MLKEM768_X25519.is_supported()
            || ! PublicKeyAlgorithm::MLKEM1024_X448.is_supported()
        {
            eprintln!("Skipping: the backend lacks ML-KEM");
            assert_ne!(rfc9980::backend_has_rfc9980(), Some(true));
            return Ok(());
        }
        let both = Features::empty().set_seipdv1().set_seipdv2();

        // v4: a classic encryption subkey, and ML-KEM-768+X25519,
        // which RFC 9980, Section 4.3.2 allows in v4 keys.
        let v4 = classic_cert(4, "v4", both.clone())?;
        let classic4 = encryption_keys(&v4);
        assert_eq!(classic4.len(), 1);
        check_recipients_of(&v4, &classic4, "v4, classic only")?;
        let v4 = add_encryption_subkey(
            v4, Key4::generate_mlkem768_x25519()?.into())?;
        let pq4 = encryption_keys(&v4).into_iter()
            .filter(|k| is_post_quantum_kem(k.pk_algo()))
            .collect::<Vec<_>>();
        assert_eq!(pq4.len(), 1);
        check_recipients_of(&v4, &pq4, "v4, classic and ML-KEM-768")?;

        // The post-quantum key revoked: back to the classic key.
        let v4 = revoke_subkey(v4, &pq4[0].fingerprint())?;
        check_recipients_of(&v4, &classic4, "v4, ML-KEM-768 revoked")?;

        // v6: a classic encryption subkey, and both ML-KEM
        // composites.
        let v6 = classic_cert(6, "v6", both)?;
        let classic6 = encryption_keys(&v6);
        assert_eq!(classic6.len(), 1);
        check_recipients_of(&v6, &classic6, "v6, classic only")?;
        let v6 = add_encryption_subkey(
            v6, Key6::generate_mlkem768_x25519()?.into())?;
        let v6 = add_encryption_subkey(
            v6, Key6::generate_mlkem1024_x448()?.into())?;
        let pq6 = encryption_keys(&v6).into_iter()
            .filter(|k| is_post_quantum_kem(k.pk_algo()))
            .collect::<Vec<_>>();
        assert_eq!(pq6.len(), 2);
        assert_eq!(encryption_keys(&v6).len(), 3);
        check_recipients_of(&v6, &pq6, "v6, classic and both ML-KEM")?;

        // A second classic encryption subkey: still both ML-KEM keys
        // only.
        let v6 = add_encryption_subkey(
            v6, Key6::generate_x25519()?.into())?;
        assert_eq!(encryption_keys(&v6).len(), 4);
        check_recipients_of(&v6, &pq6, "v6, two classic and both ML-KEM")?;
        Ok(())
    }

    /// A post-quantum encryption key that the backend cannot use is
    /// not usable: we encrypt to the classic key of the certificate.
    ///
    /// The post-quantum key is not a key (see `dummy_public_key`), so
    /// this runs only with a backend that lacks ML-KEM-768+X25519.
    #[test]
    fn rfc9980_encrypt_without_backend_support() -> openpgp::Result<()> {
        let algo = PublicKeyAlgorithm::MLKEM768_X25519;
        if algo.is_supported() {
            eprintln!("Skipping: the backend has {}", algo);
            return Ok(());
        }
        assert_ne!(rfc9980::backend_has_rfc9980(), Some(true));

        let cert = classic_cert(
            4, "v4", Features::empty().set_seipdv1().set_seipdv2())?;
        let classic = encryption_keys(&cert);
        assert_eq!(classic.len(), 1);
        let pq: Key<PublicParts, SubordinateRole> =
            Key4::new(std::time::SystemTime::now()
                      - std::time::Duration::new(60, 0),
                      algo, dummy_public_key(algo))?.into();
        let signer = cert.primary_key().key().clone()
            .parts_into_secret()?.into_keypair()?;
        let cert = SubkeyBuilder::new(
            cert.with_policy(crate::NP, None)?, pq,
            KeyFlags::empty()
                .set_transport_encryption()
                .set_storage_encryption())?
            .set_primary_key_signer(signer)
            .attach_cert()?;
        assert_eq!(cert.keys().subkeys().count(), 2);

        check_recipients_of(&cert, &classic, "v4, unusable ML-KEM-768")
    }

    #[test]
    fn prefer_pqc_enc_subkey() {
        assert_eq!(unsafe { rnp_op_encrypt_prefer_pqc_enc_subkey(null_mut()) },
                   RNP_ERROR_NULL_POINTER.as_u32());
    }

    /// The packet versions and the cipher with recipients of RFC 9980
    /// next to a recipient that does not support SEIPDv2.
    ///
    /// Then Sequoia writes SEIPDv1 with v3 PKESK packets
    /// (RFC 9580, Section 10.3.2.1).  RFC 9980, Section 4.3.1: with a
    /// v3 PKESK packet for an ML-KEM composite, "the symmetric
    /// algorithm used MUST be AES-128, AES-192 or AES-256"; we refuse
    /// to encrypt otherwise.  Sequoia cannot write a v3 PKESK packet
    /// for ML-KEM-1024+X448, so we refuse to encrypt to it then
    /// (answer 7a of the project's design questions).
    ///
    /// Requires a cryptographic backend that supports ML-KEM.
    #[test]
    fn rfc9980_encrypt_with_seipdv1_recipient() -> openpgp::Result<()> {
        if ! PublicKeyAlgorithm::MLKEM768_X25519.is_supported()
            || ! PublicKeyAlgorithm::MLKEM1024_X448.is_supported()
        {
            eprintln!("Skipping: the backend lacks ML-KEM");
            assert_ne!(rfc9980::backend_has_rfc9980(), Some(true));
            return Ok(());
        }
        use SymmetricAlgorithm::*;

        let v1_only = classic_cert(4, "v1 only",
                                   Features::empty().set_seipdv1())?;
        let v1_key = encryption_keys(&v1_only).pop().unwrap();
        let v2_too = classic_cert(
            4, "v2 too", Features::empty().set_seipdv1().set_seipdv2())?;
        let v2_key = encryption_keys(&v2_too).pop().unwrap();

        let vector = |section: &str| rfc9980::VECTORS.iter()
            .find(|v| v.section == section).unwrap();
        let mut tsks = vec![v1_only.clone(), v2_too.clone()];
        for v in rfc9980::VECTORS {
            tsks.push(Cert::from_bytes(v.tsk)?);
        }
        let ctx = ctx_with_certs(&tsks.iter().collect::<Vec<_>>());
        let pq = |section: &str| {
            let tsk = Cert::from_bytes(vector(section).tsk).unwrap();
            let key = tsk.keys().subkeys().next().unwrap().key().clone()
                .parts_into_public().role_into_unspecified();
            (tsk, key)
        };

        // ML-KEM-768+X25519 in a v6 key (A.3.1) and in a v4 key
        // (A.2.1, the case of A.2.3), next to a classic recipient that
        // supports only SEIPDv1: v3 PKESK packets and SEIPDv1, with
        // the default cipher, AES-256, and with AES-128.  Next to a
        // classic recipient that supports SEIPDv2 too: v6 and v2.
        for section in ["A.3.1", "A.2.1"] {
            let (tsk, key) = pq(section);
            for (cipher, expected) in [(None, AES256),
                                       (Some("AES128"), AES128),
                                       (Some("AES256"), AES256)]
            {
                let what = format!("{} and SEIPDv1 only, {:?}",
                                   section, cipher);
                let recipients = [locate(ctx, &tsk.fingerprint()),
                                  locate(ctx, &v1_only.fingerprint())];
                let (status, output) = encrypt(ctx, &recipients, cipher, false);
                for r in recipients {
                    rnp_try!(rnp_key_handle_destroy(r));
                }
                assert_eq!(status, OK, "{}", what);
                assert_eq!(layer(&output)?, Layer {
                    pkesks: vec![pkesk_for(3, &key), pkesk_for(3, &v1_key)],
                    seipd: 1,
                }, "{}", what);
                assert_eq!(check_decrypts(&output, &tsk, &what),
                           Some(expected), "{}", what);
                assert_eq!(check_decrypts(&output, &v1_only, &what),
                           Some(expected), "{}", what);
            }

            let what = format!("{} and SEIPDv2", section);
            let recipients = [locate(ctx, &tsk.fingerprint()),
                              locate(ctx, &v2_too.fingerprint())];
            let (status, output) = encrypt(ctx, &recipients, None, false);
            for r in recipients {
                rnp_try!(rnp_key_handle_destroy(r));
            }
            assert_eq!(status, OK, "{}", what);
            assert_eq!(layer(&output)?, Layer {
                pkesks: vec![pkesk_for(6, &key), pkesk_for(6, &v2_key)],
                seipd: 2,
            }, "{}", what);
            check_decrypts(&output, &tsk, &what);
            check_decrypts(&output, &v2_too, &what);
        }

        // A cipher other than AES is refused with a v3 PKESK packet
        // for ML-KEM-768+X25519, before anything is written.  With a
        // classic recipient alone, it is used as before, if the
        // backend has it.
        let mut classic_ciphers = Vec::new();
        for cipher in ["CAMELLIA256", "CAMELLIA128", "TWOFISH", "CAST5",
                       "IDEA", "TRIPLEDES", "BLOWFISH"]
        {
            let algo = SymmetricAlgorithm::from_rnp_id(cipher).unwrap();
            for section in ["A.3.1", "A.2.1"] {
                let what = format!("{} and SEIPDv1 only, {}", section, cipher);
                let (tsk, _) = pq(section);
                let recipients = [locate(ctx, &tsk.fingerprint()),
                                  locate(ctx, &v1_only.fingerprint())];
                let (status, output) =
                    encrypt(ctx, &recipients, Some(cipher), false);
                for r in recipients {
                    rnp_try!(rnp_key_handle_destroy(r));
                }
                assert_eq!(status, RNP_ERROR_BAD_PARAMETERS.as_u32(),
                           "{}", what);
                assert!(output.is_empty(), "{}", what);
            }

            if algo.is_supported() {
                let what = format!("SEIPDv1 only, {}", cipher);
                let recipient = locate(ctx, &v1_only.fingerprint());
                let (status, output) =
                    encrypt(ctx, &[recipient], Some(cipher), false);
                rnp_try!(rnp_key_handle_destroy(recipient));
                assert_eq!(status, OK, "{}", what);
                assert_eq!(layer(&output)?, Layer {
                    pkesks: vec![pkesk_for(3, &v1_key)],
                    seipd: 1,
                }, "{}", what);
                use openpgp::policy::Policy;
                if openpgp::policy::StandardPolicy::new()
                    .symmetric_algorithm(algo).is_ok()
                {
                    assert_eq!(decrypt(&output, &v1_only)?,
                               (Some(algo), rfc9980::SIGNED_DATA.to_vec()),
                               "{}", what);
                }
                classic_ciphers.push(cipher);
            }
        }

        eprintln!("classic recipient alone with: {:?}", classic_ciphers);
        assert!(! classic_ciphers.is_empty());

        // ML-KEM-1024+X448 (A.4.1, A.7.1) next to a classic recipient
        // that supports only SEIPDv1: refused before anything is
        // written, whatever the cipher.  Next to one that supports
        // SEIPDv2: v6 and v2.
        for section in ["A.4.1", "A.7.1"] {
            let (tsk, key) = pq(section);
            assert_eq!(key.pk_algo(), PublicKeyAlgorithm::MLKEM1024_X448);
            for cipher in [None, Some("AES256"), Some("CAMELLIA256")] {
                let what = format!("{} and SEIPDv1 only, {:?}",
                                   section, cipher);
                for order in [[&tsk, &v1_only], [&v1_only, &tsk]] {
                    let recipients = order.map(|c| locate(ctx, &c.fingerprint()));
                    let (status, output) =
                        encrypt(ctx, &recipients, cipher, false);
                    for r in recipients {
                        rnp_try!(rnp_key_handle_destroy(r));
                    }
                    assert_eq!(status, RNP_ERROR_NOT_SUPPORTED.as_u32(),
                               "{}", what);
                    assert!(output.is_empty(), "{}", what);
                }
            }

            let what = format!("{} and SEIPDv2", section);
            let recipients = [locate(ctx, &tsk.fingerprint()),
                              locate(ctx, &v2_too.fingerprint())];
            let (status, output) = encrypt(ctx, &recipients, None, false);
            for r in recipients {
                rnp_try!(rnp_key_handle_destroy(r));
            }
            assert_eq!(status, OK, "{}", what);
            assert_eq!(layer(&output)?, Layer {
                pkesks: vec![pkesk_for(6, &key), pkesk_for(6, &v2_key)],
                seipd: 2,
            }, "{}", what);
            check_decrypts(&output, &tsk, &what);
            check_decrypts(&output, &v2_too, &what);
        }

        rnp_try!(rnp_ffi_destroy(ctx));
        Ok(())
    }

    /// `check_recipients` on every backend, with keys that are not
    /// keys (see `dummy_public_key`): it never computes with them.
    #[test]
    fn check_recipients_rules() -> openpgp::Result<()> {
        use SymmetricAlgorithm::*;
        let dummy = |algo| -> Key<UnspecifiedParts, UnspecifiedRole> {
            Key6::<PublicParts, UnspecifiedRole>::new(
                std::time::SystemTime::now(), algo, dummy_public_key(algo))
                .unwrap().parts_into_unspecified().into()
        };
        let mlkem768 = dummy(PublicKeyAlgorithm::MLKEM768_X25519);
        let mlkem1024 = dummy(PublicKeyAlgorithm::MLKEM1024_X448);
        let (classic, _) = CertBuilder::new()
            .add_transport_encryption_subkey().generate()?;
        let classic: Key<UnspecifiedParts, UnspecifiedRole> =
            classic.keys().subkeys().next().unwrap().key().clone()
            .parts_into_unspecified().role_into_unspecified();
        let v1 = Features::empty().set_seipdv1();
        let v2 = Features::empty().set_seipdv1().set_seipdv2();
        let none = Features::empty();

        let status = |recipients: &[(&Features, &Key<_, _>)], cipher| {
            let recipients = recipients.iter()
                .map(|(f, k)| ((*f).clone(), (*k).clone()))
                .collect::<Vec<_>>();
            match check_recipients(&recipients, cipher) {
                Ok(()) => OK,
                Err(e) => match e.downcast::<Error>() {
                    Ok(e) => RnpStatus::from(e).as_u32(),
                    Err(e) => panic!("unexpected error: {}", e),
                },
            }
        };

        let bad = RNP_ERROR_BAD_PARAMETERS.as_u32();
        let unsupported = RNP_ERROR_NOT_SUPPORTED.as_u32();
        let cases: &[(&[(&Features, &Key<_, _>)], SymmetricAlgorithm, u32)] = &[
            // No recipients: left to Sequoia, as before.
            (&[], Camellia256, OK),
            // Classic recipients: any cipher, as before.
            (&[(&v1, &classic)], Camellia256, OK),
            (&[(&none, &classic)], Blowfish, OK),
            (&[(&v2, &classic)], Twofish, OK),
            // SEIPDv2 with v6 PKESK packets: the rule of Section
            // 4.3.1 is about v3 PKESK packets.
            (&[(&v2, &mlkem768)], Camellia256, OK),
            (&[(&v2, &mlkem1024)], Camellia256, OK),
            (&[(&v2, &mlkem768), (&v2, &mlkem1024), (&v2, &classic)],
             AES128, OK),
            // SEIPDv1 with v3 PKESK packets: AES only.
            (&[(&v1, &mlkem768)], AES128, OK),
            (&[(&v1, &mlkem768)], AES192, OK),
            (&[(&v1, &mlkem768)], AES256, OK),
            (&[(&none, &mlkem768)], AES256, OK),
            (&[(&v2, &mlkem768), (&v1, &classic)], AES256, OK),
            (&[(&v1, &mlkem768)], Camellia256, bad),
            (&[(&none, &mlkem768)], Blowfish, bad),
            (&[(&v2, &mlkem768), (&v1, &classic)], Twofish, bad),
            (&[(&v1, &classic), (&v2, &mlkem768)], Camellia128, bad),
            // ML-KEM-1024+X448 with a v3 PKESK packet: Sequoia
            // cannot write it.
            (&[(&v1, &mlkem1024)], AES256, unsupported),
            (&[(&v2, &mlkem1024), (&v1, &classic)], AES256, unsupported),
            (&[(&v1, &classic), (&v2, &mlkem1024)], AES128, unsupported),
            (&[(&none, &mlkem1024)], Camellia256, unsupported),
        ];
        for (i, (recipients, cipher, expected)) in cases.iter().enumerate() {
            assert_eq!(status(recipients, *cipher), *expected,
                       "case {}: {:?}", i, cipher);
        }
        Ok(())
    }
}
