use std::io::Write;

use libc::{
    c_char,
    c_void,
};

use sequoia_openpgp as openpgp;
use openpgp::{
    Cert,
    packet::{
        Key,
        key::{
            PublicParts,
            SecretParts,
            UnspecifiedRole,
        },
    },
    serialize::stream::*,
    types::{
        HashAlgorithm,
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
    policy::{
        check_key_version_binding,
        signing_hash_algo,
    },
};

pub struct RnpOpSign<'a> {
    ctx: &'a mut RnpContext,
    input: &'a mut RnpInput,
    output: &'a mut RnpOutput<'a>,
    secret_keys: Vec<Key<SecretParts, UnspecifiedRole>>,
    agent_keys: Vec<(Option<Cert>, Key<PublicParts, UnspecifiedRole>)>,
    hash: Option<HashAlgorithm>,
    armor: bool,
    csf: bool,
}

impl RnpOpSign<'_> {
    /// Returns the hash algorithm to make the signatures with.
    fn hash_algo(&self) -> HashAlgorithm {
        signing_hash_algo(
            self.hash.unwrap_or_default(),
            self.secret_keys.iter().map(|k| k.pk_algo())
                .chain(self.agent_keys.iter().map(|(_, k)| k.pk_algo())))
    }
}

/// Checks that the key may make signatures.
///
/// Sequoia does not ask the policy when it signs.  So a key that
/// violates the key version binding of RFC 9980 (Section 3.5) could
/// sign: a v4 key using one of the signature algorithms of RFC 9980
/// would make v4 signatures, which RFC 9980 forbids (Sections 5.3.1
/// and 6.2.1).  This is the only check: like for any other key, the
/// caller is expected to check that the key is valid and allows
/// signing.
pub(crate) fn check_signing_key(key: &RnpKey) -> openpgp::Result<()> {
    use std::ops::Deref;

    // The rule depends on whether the key is a primary key only for
    // ML-KEM-768+X25519, which cannot sign.  If we do not know the
    // certificate, we apply the rule for primary keys.
    let primary = key.try_cert()
        .map(|cert| cert.fingerprint() == key.fingerprint())
        .unwrap_or(true);
    check_key_version_binding(key.deref().version(), key.pk_algo(), primary)
}

#[no_mangle] pub unsafe extern "C"
fn rnp_op_sign_detached_create<'a>(op: *mut *mut RnpOpSign<'a>,
                                   ctx: *mut RnpContext,
                                   input: *mut RnpInput,
                                   output: *mut RnpOutput<'a>)
                                   -> RnpResult
{
    rnp_function!(rnp_op_sign_detached_create, crate::TRACE);
    let op = assert_ptr_mut!(op);
    let ctx = assert_ptr_mut!(ctx);
    let input = assert_ptr_mut!(input);
    let output = assert_ptr_mut!(output);

    *op = Box::into_raw(Box::new(RnpOpSign {
        ctx,
        input,
        output,
        secret_keys: Vec::new(),
        agent_keys: Vec::new(),
        hash: None,
        armor: false,
        csf: false,
    }));
    rnp_success!()
}

#[no_mangle] pub unsafe extern "C"
fn rnp_op_sign_cleartext_create<'a>(op: *mut *mut RnpOpSign<'a>,
                                    ctx: *mut RnpContext,
                                    input: *mut RnpInput,
                                    output: *mut RnpOutput<'a>)
                                    -> RnpResult
{
    rnp_function!(rnp_op_sign_cleartext_create, crate::TRACE);
    let op = assert_ptr_mut!(op);
    let ctx = assert_ptr_mut!(ctx);
    let input = assert_ptr_mut!(input);
    let output = assert_ptr_mut!(output);

    *op = Box::into_raw(Box::new(RnpOpSign {
        ctx,
        input,
        output,
        secret_keys: Vec::new(),
        agent_keys: Vec::new(),
        hash: None,
        armor: false,
        csf: true,
    }));
    rnp_success!()
}

#[no_mangle] pub unsafe extern "C"
fn rnp_op_sign_destroy(op: *mut RnpOpSign) -> RnpResult {
    rnp_function!(rnp_op_sign_destroy, crate::TRACE);
    arg!(op);

    if ! op.is_null() {
        drop(Box::from_raw(op));
    }
    rnp_success!()
}


#[no_mangle] pub unsafe extern "C"
fn rnp_op_sign_execute(op: *mut RnpOpSign) -> RnpResult {
    rnp_function!(rnp_op_sign_execute, crate::TRACE);
    let op = assert_ptr_mut!(op);

    fn sign(op: &mut RnpOpSign) -> openpgp::Result<()> {
        assert!(! op.csf);

        let hash = op.hash_algo();

        let mut signature = Vec::new();
        let mut message = if op.armor {
            // Like RNP, end the lines of the armor with CRLF.
            Armorer::new(Message::new(CrLfWriter::new(&mut signature)))
                .kind(openpgp::armor::Kind::Signature)
                .build()?
        } else {
            Message::new(&mut signature)
        };

        // Maybe sign the message.
        if let Some(key) = op.secret_keys.pop() {
            let s =
                op.ctx.decrypt_key_for(None, key, RnpPasswordFor::Sign)?
                .into_keypair()?;
            let mut signer = Signer::new(message, s)?
                .hash_algo(hash)?
                .detached();

            for key in op.secret_keys.drain(..) {
                let s =
                    op.ctx.decrypt_key_for(None, key, RnpPasswordFor::Sign)?
                    .into_keypair()?;
                signer = signer.add_signer(s)?;
            }

            for (cert, key) in &op.agent_keys {
                let s = gpg::agent_keypair(&*op.ctx.policy(), &cert, &key)?;
                signer = signer.add_signer(s)?;
            }

            message = signer.build()?;
        } else if let Some((cert, key)) = op.agent_keys.get(0) {
            let s = gpg::agent_keypair(&*op.ctx.policy(), &cert, &key)?;
            let mut signer = Signer::new(message, s)?
                .hash_algo(hash)?
                .detached();

            for (cert, key) in &op.agent_keys[1..] {
                let s = gpg::agent_keypair(&*op.ctx.policy(), &cert, &key)?;
                signer = signer.add_signer(s)?;
            }

            message = signer.build()?;
        }

        std::io::copy(op.input, &mut message)?;
        message.finalize()?;

        // Stash the message.
        op.ctx.plaintext_cache.stash(&op.input, &signature);
        // And write the signature to the sink.
        op.output.write_all(&signature)?;

        Ok(())
    }

    fn clearsign(op: &mut RnpOpSign) -> openpgp::Result<()> {
        assert!(op.csf);

        let hash = op.hash_algo();

        let mut message = Message::new(&mut op.output);

        // Maybe sign the message.
        if let Some(key) = op.secret_keys.pop() {
            let s =
                op.ctx.decrypt_key_for(None, key, RnpPasswordFor::Sign)?
                .into_keypair()?;
            let mut signer = Signer::new(message, s)?
                .hash_algo(hash)?
                .cleartext();

            for key in op.secret_keys.drain(..) {
                let s =
                    op.ctx.decrypt_key_for(None, key, RnpPasswordFor::Sign)?
                    .into_keypair()?;
                signer = signer.add_signer(s)?;
            }

            for (cert, key) in &op.agent_keys {
                let s = gpg::agent_keypair(&*op.ctx.policy(), &cert, &key)?;
                signer = signer.add_signer(s)?;
            }

            message = signer.build()?;
        } else if let Some((cert, key)) = op.agent_keys.get(0) {
            let s = gpg::agent_keypair(&*op.ctx.policy(), &cert, &key)?;
            let mut signer = Signer::new(message, s)?
                .hash_algo(hash)?
                .cleartext();

            for (cert, key) in &op.agent_keys[1..] {
                let s = gpg::agent_keypair(&*op.ctx.policy(), &cert, &key)?;
                signer = signer.add_signer(s)?;
            }

            message = signer.build()?;
        }

        std::io::copy(op.input, &mut message)?;
        message.finalize()?;

        Ok(())
    }

    if op.csf {
        rnp_return!(clearsign(op))
    } else {
        rnp_return!(sign(op))
    }
}

#[no_mangle] pub unsafe extern "C"
fn rnp_op_sign_add_signature(op: *mut RnpOpSign,
                             key: *const RnpKey,
                             sig: *mut *mut c_void)
                             -> RnpResult {
    rnp_function!(rnp_op_sign_add_signature, crate::TRACE);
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
        op.secret_keys.push(k);
        RNP_SUCCESS
    } else if (*key.ctx).certs.key_on_agent(key.deref()) {
        let cert = key.try_cert().map(|c| c.deref().clone());
        let key = key.deref().clone().parts_into_public();
        op.agent_keys.push((cert, key));
        RNP_SUCCESS
    } else {
        RNP_ERROR_NO_SUITABLE_KEY
    })
}

#[no_mangle] pub unsafe extern "C"
fn rnp_op_sign_set_armor(op: *mut RnpOpSign,
                         armored: bool)
                         -> RnpResult {
    rnp_function!(rnp_op_sign_set_armor, crate::TRACE);
    let op = assert_ptr_mut!(op);
    arg!(armored);
    (*op).armor = armored;
    rnp_success!()
}

#[no_mangle] pub unsafe extern "C"
fn rnp_op_sign_set_hash(op: *mut RnpOpSign,
                        hash: *const c_char)
                        -> RnpResult {
    rnp_function!(rnp_op_sign_set_hash, crate::TRACE);
    let op = assert_ptr_mut!(op);
    let hash = assert_str!(hash);
    (*op).hash = Some(rnp_try!(HashAlgorithm::from_rnp_id(hash)));
    rnp_success!()
}


#[cfg(test)]
mod tests {
    use std::ptr::null_mut;

    use super::*;

    use libc::size_t;

    use openpgp::{
        Fingerprint,
        Packet,
        PacketPile,
        cert::CertBuilder,
        crypto::{
            SessionKey,
            mpi,
        },
        packet::{
            PKESK,
            SKESK,
            Signature,
            UserID,
            key::{
                Key6,
                Unencrypted,
            },
        },
        parse::{
            Parse,
            stream::*,
        },
        types::{
            PublicKeyAlgorithm,
            SymmetricAlgorithm,
        },
    };

    use crate::{
        RnpOutput,
        rnp_ffi_destroy,
        rnp_input_destroy,
        rnp_input_from_memory,
        rnp_output_destroy,
        rnp_output_memory_get_buf,
        rnp_output_to_memory,
        key::{
            rnp_key_handle_destroy,
            rnp_locate_key,
        },
        op_encrypt::*,
        op_verify::tests::{
            ctx_with_certs,
            execute,
        },
        policy::{
            OctopusPolicy,
            check_signature,
        },
        testdata::{
            key_version_binding,
            rfc9980,
            signatures::can_sign_using,
        },
    };

    macro_rules! rnp_try {
        ($e: expr) => {{
            let r = unsafe { $e };
            assert_eq!(r, RNP_SUCCESS.as_u32());
        }}
    }

    const OK: RnpResult = RNP_SUCCESS.as_u32();

    /// The ways to sign through RNP's interface.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Mode {
        /// A detached signature.
        Detached,
        /// A detached signature with ASCII Armor.
        DetachedArmored,
        /// A cleartext signature.
        Cleartext,
        /// An encrypted and signed message.
        EncryptAndSign,
    }

    /// Returns the handle of the key with the given fingerprint.
    fn locate(ctx: *mut RnpContext, fp: &Fingerprint) -> *mut RnpKey {
        let fp = std::ffi::CString::new(fp.to_hex()).unwrap();
        let mut key: *mut RnpKey = null_mut();
        rnp_try!(rnp_locate_key(ctx,
                                b"fingerprint\x00".as_ptr() as *const c_char,
                                fp.as_ptr(),
                                &mut key as *mut *mut _));
        assert!(! key.is_null());
        key
    }

    /// Signs `rfc9980::SIGNED_DATA` with the given keys through RNP's
    /// interface, and returns the output.
    ///
    /// If `hash` is given, it is set as the hash algorithm.  If the
    /// mode is `EncryptAndSign`, the message is encrypted to
    /// `recipient`.  If a call fails, this returns what it returned.
    fn sign(ctx: *mut RnpContext, keys: &[*mut RnpKey], mode: Mode,
            hash: Option<&str>, recipient: Option<*mut RnpKey>)
            -> std::result::Result<Vec<u8>, RnpResult>
    {
        let data = rfc9980::SIGNED_DATA;
        let mut input: *mut RnpInput = null_mut();
        rnp_try!(rnp_input_from_memory(&mut input as *mut *mut _,
                                       data.as_ptr(), data.len(), false));
        let mut output: *mut RnpOutput = null_mut();
        rnp_try!(rnp_output_to_memory(&mut output as *mut *mut _, 0));
        let hash = hash.map(|h| std::ffi::CString::new(h).unwrap());

        let result = (|| {
            let check = |r: RnpResult| if r == OK { Ok(()) } else { Err(r) };
            if mode == Mode::EncryptAndSign {
                let mut op: *mut RnpOpEncrypt = null_mut();
                rnp_try!(rnp_op_encrypt_create(
                    &mut op as *mut *mut _, ctx, input, output));
                let r = (|| {
                    check(unsafe {
                        rnp_op_encrypt_add_recipient(
                            op, recipient.expect("a recipient"))
                    })?;
                    for key in keys {
                        check(unsafe {
                            rnp_op_encrypt_add_signature(op, *key, null_mut())
                        })?;
                    }
                    if let Some(hash) = &hash {
                        check(unsafe {
                            rnp_op_encrypt_set_hash(op, hash.as_ptr())
                        })?;
                    }
                    check(unsafe { rnp_op_encrypt_execute(op) })
                })();
                rnp_try!(rnp_op_encrypt_destroy(op));
                r
            } else {
                let mut op: *mut RnpOpSign = null_mut();
                if mode == Mode::Cleartext {
                    rnp_try!(rnp_op_sign_cleartext_create(
                        &mut op as *mut *mut _, ctx, input, output));
                } else {
                    rnp_try!(rnp_op_sign_detached_create(
                        &mut op as *mut *mut _, ctx, input, output));
                }
                let r = (|| {
                    for key in keys {
                        check(unsafe {
                            rnp_op_sign_add_signature(op, *key, null_mut())
                        })?;
                    }
                    if let Some(hash) = &hash {
                        check(unsafe {
                            rnp_op_sign_set_hash(op, hash.as_ptr())
                        })?;
                    }
                    check(unsafe {
                        rnp_op_sign_set_armor(
                            op, mode == Mode::DetachedArmored)
                    })?;
                    check(unsafe { rnp_op_sign_execute(op) })
                })();
                rnp_try!(rnp_op_sign_destroy(op));
                r
            }
        })();

        let mut buf: *mut u8 = null_mut();
        let mut len: size_t = 0;
        rnp_try!(rnp_output_memory_get_buf(
            output, &mut buf as *mut *mut _, &mut len as *mut _, false));
        let data = if len == 0 {
            Vec::new()
        } else {
            unsafe { std::slice::from_raw_parts(buf, len) }.to_vec()
        };
        rnp_try!(rnp_output_destroy(output));
        rnp_try!(rnp_input_destroy(input));
        result.map(|()| data)
    }

    /// What Sequoia says about a signed message, using the policy of
    /// the Octopus.
    #[derive(Default)]
    struct Helper {
        /// The certificates of the signers.
        certs: Vec<Cert>,
        /// The key that the message is encrypted to, if it is.
        tsk: Option<Cert>,
        /// The signatures that are good.
        good: Vec<Signature>,
        /// The number of signatures that are not good.
        bad: usize,
    }

    impl VerificationHelper for Helper {
        fn get_certs(&mut self, _: &[openpgp::KeyHandle])
                     -> openpgp::Result<Vec<Cert>>
        {
            Ok(self.certs.clone())
        }

        fn check(&mut self, structure: MessageStructure)
                 -> openpgp::Result<()>
        {
            for layer in structure {
                if let MessageLayer::SignatureGroup { results } = layer {
                    for result in results {
                        match result {
                            Ok(good) => self.good.push(good.sig.clone()),
                            Err(_) => self.bad += 1,
                        }
                    }
                }
            }
            Ok(())
        }
    }

    impl DecryptionHelper for Helper {
        fn decrypt(&mut self, pkesks: &[PKESK], _: &[SKESK],
                   sym_algo: Option<SymmetricAlgorithm>,
                   decrypt: &mut dyn FnMut(Option<SymmetricAlgorithm>,
                                           &SessionKey) -> bool)
                   -> openpgp::Result<Option<Cert>>
        {
            let tsk = self.tsk.as_ref().expect("an encrypted message");
            for ka in tsk.keys().secret() {
                let mut keypair = ka.key().clone().into_keypair()?;
                for pkesk in pkesks {
                    if let Some((algo, sk)) =
                        pkesk.decrypt(&mut keypair, sym_algo)
                    {
                        if decrypt(algo, &sk) {
                            return Ok(None);
                        }
                    }
                }
            }
            Err(anyhow::anyhow!("cannot decrypt"))
        }
    }

    /// Verifies the output of `sign` using Sequoia and the policy of
    /// the Octopus, and returns the good signatures and the number of
    /// the others.
    ///
    /// If the mode is `EncryptAndSign`, `tsk` must be able to decrypt
    /// the message.
    fn verify(output: &[u8], mode: Mode, certs: Vec<Cert>,
              tsk: Option<Cert>)
              -> openpgp::Result<(Vec<Signature>, usize)>
    {
        let p = &OctopusPolicy::default();
        let helper = Helper { certs, tsk, ..Default::default() };
        let mut content = Vec::new();
        let helper = match mode {
            Mode::Detached | Mode::DetachedArmored => {
                let mut v = DetachedVerifierBuilder::from_bytes(output)?
                    .with_policy(p, None, helper)?;
                v.verify_bytes(rfc9980::SIGNED_DATA)?;
                v.into_helper()
            },
            Mode::Cleartext => {
                let mut v = VerifierBuilder::from_bytes(output)?
                    .with_policy(p, None, helper)?;
                std::io::copy(&mut v, &mut content)?;
                v.into_helper()
            },
            Mode::EncryptAndSign => {
                let mut v = DecryptorBuilder::from_bytes(output)?
                    .with_policy(p, None, helper)?;
                std::io::copy(&mut v, &mut content)?;
                v.into_helper()
            },
        };
        if mode == Mode::Cleartext || mode == Mode::EncryptAndSign {
            assert_eq!(content, rfc9980::SIGNED_DATA);
        }
        Ok((helper.good, helper.bad))
    }

    /// Returns the signature packets of a signature that is not
    /// encrypted.
    fn signature_packets(output: &[u8]) -> openpgp::Result<Vec<Signature>> {
        Ok(PacketPile::from_bytes(output)?.descendants()
           .filter_map(|p| match p {
               Packet::Signature(sig) => Some(sig.clone()),
               _ => None,
           })
           .collect())
    }

    /// Verifies the output of `sign` through RNP's interface, and
    /// returns what the operation returned, and the status of each
    /// signature.
    fn verify_ffi(ctx: *mut RnpContext, output: &[u8], mode: Mode)
                  -> (RnpResult, Vec<RnpResult>)
    {
        let outcome = match mode {
            Mode::Detached | Mode::DetachedArmored =>
                execute(ctx, rfc9980::SIGNED_DATA, Some(output), None),
            Mode::Cleartext | Mode::EncryptAndSign => {
                let outcome = execute(ctx, output, None, None);
                assert_eq!(outcome.output, rfc9980::SIGNED_DATA);
                outcome
            },
        };
        (outcome.status, outcome.signatures)
    }

    /// Signs with the primary keys of RFC 9980, Appendix A, in every
    /// mode, and checks what was signed: the signatures are v6 for a
    /// v6 key, they satisfy the rules of RFC 9980 for signatures, and
    /// Sequoia with the policy of the Octopus and the Octopus itself
    /// both say that they are good.
    ///
    /// RFC 9980, Sections 5.3.1 and 6.2.1: a signature using ML-DSA
    /// or SLH-DSA "MUST use a hash algorithm with a digest size of at
    /// least 256 bits".  If the caller asks for a smaller one, we use
    /// SHA-256, like RNP.  For the classic keys of Appendix A, we
    /// sign with what the caller asked for, as before.
    ///
    /// Signing requires a cryptographic backend that supports the
    /// algorithm, and SLH-DSA-SHAKE-128s and SLH-DSA-SHAKE-256s are
    /// too slow except with OpenSSL, see `can_sign_using`.  We make
    /// sure that we signed with the keys we expect to sign with on
    /// each backend.
    #[test]
    fn rfc9980_sign() -> openpgp::Result<()> {
        use HashAlgorithm::*;

        // The mode, the hash algorithm to ask for, and what we expect
        // with a post-quantum key.
        let pq_cases = [
            (Mode::Detached, None, HashAlgorithm::default()),
            (Mode::Detached, Some("SHA384"), SHA384),
            (Mode::DetachedArmored, Some("SHA224"), SHA256),
            (Mode::Cleartext, Some("SHA1"), SHA256),
            (Mode::EncryptAndSign, Some("SHA224"), SHA256),
        ];
        // With a classic key.
        let classic_cases = [
            (Mode::Detached, None, HashAlgorithm::default()),
            (Mode::DetachedArmored, Some("SHA256"), SHA256),
            (Mode::Cleartext, Some("SHA384"), SHA384),
            (Mode::EncryptAndSign, Some("SHA256"), SHA256),
        ];

        let mut signed_with = Vec::new();
        for v in rfc9980::VECTORS {
            let tsk = Cert::from_bytes(v.tsk)?;
            let algo = tsk.primary_key().key().pk_algo();
            assert_eq!(u8::from(algo), v.primary.algo);
            if ! can_sign_using(algo) {
                eprintln!("{}: not signing using {}", v.section, algo);
                continue;
            }
            let pq = (30..=34).contains(&v.primary.algo);
            let cases: &[_] = if pq { &pq_cases } else { &classic_cases };

            let ctx = ctx_with_certs(&[&tsk]);
            let signer = locate(ctx, &tsk.fingerprint());
            let recipient = locate(
                ctx, &tsk.keys().subkeys().next().unwrap().key().fingerprint());
            // Decrypting the messages requires the algorithm of the
            // subkey.
            let can_decrypt = tsk.keys().subkeys().next().unwrap().key()
                .pk_algo().is_supported();

            for (mode, hash, expected_hash) in cases.iter().cloned() {
                let what = format!("{} {}, {:?}, {:?}",
                                   v.section, algo, mode, hash);
                if mode == Mode::EncryptAndSign && ! can_decrypt {
                    eprintln!("{}: cannot decrypt, skipping", what);
                    continue;
                }

                let output = sign(ctx, &[signer], mode, hash,
                                  Some(recipient))
                    .unwrap_or_else(|r| panic!("{}: {:#x}", what, r));

                // Sequoia says the signature is good under the policy
                // of the Octopus.
                let (good, bad) = verify(&output, mode, vec![tsk.clone()],
                                         Some(tsk.clone()))?;
                assert_eq!(bad, 0, "{}", what);
                assert_eq!(good.len(), 1, "{}", what);
                let sig = &good[0];

                // It is what we meant to make.
                assert_eq!(sig.version() as u32, v.version, "{}", what);
                assert_eq!(sig.pk_algo(), algo, "{}", what);
                assert_eq!(sig.hash_algo(), expected_hash, "{}", what);
                assert_eq!(sig.issuer_fingerprints().collect::<Vec<_>>(),
                           vec![&tsk.fingerprint()], "{}", what);
                check_signature(sig)?;
                if v.version == 6 {
                    assert!(! sig.salt().map(|s| s.is_empty())
                            .unwrap_or(true), "{}", what);
                }
                if mode != Mode::EncryptAndSign {
                    // What Sequoia verified is what was written.
                    assert_eq!(signature_packets(&output)?, vec![sig.clone()],
                               "{}", what);
                }

                // The Octopus says so, too.
                assert_eq!(verify_ffi(ctx, &output, mode), (OK, vec![OK]),
                           "{}", what);
            }

            signed_with.push(v.primary.algo);
            rnp_try!(rnp_key_handle_destroy(signer));
            rnp_try!(rnp_key_handle_destroy(recipient));
            rnp_try!(rnp_ffi_destroy(ctx));
        }

        // Make sure that we tested what we meant to test.
        eprintln!("signed with: {:?}", signed_with);
        // A.1.1 and A.2.1 have Ed25519 primary keys.
        assert!(signed_with.iter().filter(|a| **a == 27).count() == 2);
        if let Some(mut expected) =
            crate::testdata::signatures::expected_signers()
        {
            expected.dedup();
            signed_with.dedup();
            assert_eq!(signed_with, expected);
        }
        Ok(())
    }

    /// Signing with a post-quantum key next to a classic key.
    ///
    /// If the hash algorithm the caller asks for is too small for the
    /// post-quantum key, both signatures use SHA-256: Sequoia uses
    /// one hash algorithm for all signatures.  This is different from
    /// RNP, which would use SHA-256 only for the post-quantum key.
    /// Without a post-quantum key, we use what the caller asked for,
    /// as before.
    #[test]
    fn rfc9980_sign_next_to_classic() -> openpgp::Result<()> {
        // A classic v4 certificate, and A.3.1 (ML-DSA-65+Ed25519).
        let (classic, _) = CertBuilder::new()
            .add_userid("classic")
            .add_signing_subkey()
            .set_profile(openpgp::Profile::RFC4880)?
            .generate()?;
        let classic_signer = classic.keys().subkeys().next().unwrap().key()
            .fingerprint();
        let v = rfc9980::VECTORS.iter().find(|v| v.section == "A.3.1")
            .unwrap();
        let pq = Cert::from_bytes(v.tsk)?;
        assert_eq!(pq.primary_key().key().pk_algo(),
                   PublicKeyAlgorithm::MLDSA65_Ed25519);

        let ctx = ctx_with_certs(&[&classic, &pq]);
        let classic_key = locate(ctx, &classic_signer);
        let pq_key = locate(ctx, &pq.fingerprint());
        let certs = vec![classic.clone(), pq.clone()];

        // Only the classic key, with a hash algorithm that would be
        // too small for a post-quantum key.
        for mode in [Mode::Detached, Mode::Cleartext] {
            let output = sign(ctx, &[classic_key], mode, Some("SHA224"),
                              None)
                .unwrap_or_else(|r| panic!("{:?}: {:#x}", mode, r));
            let sigs = signature_packets(&output)?;
            assert_eq!(sigs.len(), 1);
            assert_eq!(sigs[0].hash_algo(), HashAlgorithm::SHA224);
            assert_eq!(sigs[0].version(), 4);
        }

        if ! can_sign_using(PublicKeyAlgorithm::MLDSA65_Ed25519) {
            assert_ne!(rfc9980::backend_has_rfc9980(), Some(true));
            eprintln!("cannot sign using ML-DSA-65+Ed25519, skipping");
        } else {
            for mode in [Mode::Detached, Mode::Cleartext] {
                let output = sign(ctx, &[classic_key, pq_key], mode,
                                  Some("SHA224"), None)
                    .unwrap_or_else(|r| panic!("{:?}: {:#x}", mode, r));
                let mut sigs = signature_packets(&output)?;
                sigs.sort_by_key(|s| s.version());
                assert_eq!(sigs.iter().map(|s| (s.version(), s.pk_algo(),
                                                 s.hash_algo()))
                           .collect::<Vec<_>>(),
                           vec![(4, PublicKeyAlgorithm::EdDSA,
                                 HashAlgorithm::SHA256),
                                (6, PublicKeyAlgorithm::MLDSA65_Ed25519,
                                 HashAlgorithm::SHA256)],
                           "{:?}", mode);
                if mode == Mode::Cleartext {
                    // A cleartext signature by a v4 and a v6 key does
                    // not verify, neither using Sequoia nor through
                    // RNP's interface, whatever the algorithms, while
                    // each of the signatures alone does.  This is
                    // Sequoia's, and not what this test is about.
                    continue;
                }
                let (good, bad) = verify(&output, mode, certs.clone(), None)?;
                assert_eq!((good.len(), bad), (2, 0), "{:?}", mode);
                assert_eq!(verify_ffi(ctx, &output, mode), (OK, vec![OK, OK]),
                           "{:?}", mode);
            }
        }

        rnp_try!(rnp_key_handle_destroy(classic_key));
        rnp_try!(rnp_key_handle_destroy(pq_key));
        rnp_try!(rnp_ffi_destroy(ctx));
        Ok(())
    }

    /// Returns something that has the form of a secret key of the
    /// given algorithm, but is not a key, see
    /// `key_version_binding::dummy_public_key`.
    fn dummy_secret(algo: PublicKeyAlgorithm)
                    -> openpgp::packet::key::SecretKeyMaterial
    {
        use mpi::SecretKeyMaterial::*;

        let p = |n: usize| vec![0x42; n].into();
        let secret = match algo {
            PublicKeyAlgorithm::MLDSA65_Ed25519 =>
                MLDSA65_Ed25519 { eddsa: p(32), mldsa: p(32) },
            PublicKeyAlgorithm::MLDSA87_Ed448 =>
                MLDSA87_Ed448 { eddsa: p(57), mldsa: p(32) },
            PublicKeyAlgorithm::SLHDSA128s => SLHDSA128s { secret: p(64) },
            PublicKeyAlgorithm::SLHDSA128f => SLHDSA128f { secret: p(64) },
            PublicKeyAlgorithm::SLHDSA256s => SLHDSA256s { secret: p(128) },
            PublicKeyAlgorithm::MLKEM768_X25519 =>
                MLKEM768_X25519 { ecdh: p(32), mlkem: p(64) },
            PublicKeyAlgorithm::MLKEM1024_X448 =>
                MLKEM1024_X448 { ecdh: p(56), mlkem: p(64) },
            _ => unreachable!("not an algorithm of RFC 9980"),
        };
        Unencrypted::from(secret).into()
    }

    /// Returns what `rnp_op_sign_add_signature` and
    /// `rnp_op_encrypt_add_signature` return for the key.
    fn add_signature(ctx: *mut RnpContext, fp: &Fingerprint)
                     -> (RnpResult, RnpResult)
    {
        let key = locate(ctx, fp);
        let data = rfc9980::SIGNED_DATA;
        let mut input: *mut RnpInput = null_mut();
        rnp_try!(rnp_input_from_memory(&mut input as *mut *mut _,
                                       data.as_ptr(), data.len(), false));
        let mut output: *mut RnpOutput = null_mut();
        rnp_try!(rnp_output_to_memory(&mut output as *mut *mut _, 0));

        let mut op: *mut RnpOpSign = null_mut();
        rnp_try!(rnp_op_sign_detached_create(
            &mut op as *mut *mut _, ctx, input, output));
        let sign = unsafe { rnp_op_sign_add_signature(op, key, null_mut()) };
        rnp_try!(rnp_op_sign_destroy(op));

        let mut op: *mut RnpOpEncrypt = null_mut();
        rnp_try!(rnp_op_encrypt_create(
            &mut op as *mut *mut _, ctx, input, output));
        let encrypt =
            unsafe { rnp_op_encrypt_add_signature(op, key, null_mut()) };
        rnp_try!(rnp_op_encrypt_destroy(op));

        rnp_try!(rnp_output_destroy(output));
        rnp_try!(rnp_input_destroy(input));
        rnp_try!(rnp_key_handle_destroy(key));
        (sign, encrypt)
    }

    /// RFC 9980, Section 3.5: the algorithms of RFC 9980 are to be
    /// used only in v6 keys, except for ML-KEM-768+X25519, which is
    /// also allowed in v4 encryption subkeys.  A v4 key using one of
    /// the signature algorithms would make v4 signatures, which RFC
    /// 9980 forbids (Sections 5.3.1 and 6.2.1).  Sequoia does not ask
    /// the policy when it signs, so we refuse such keys when they are
    /// added as signers.
    ///
    /// The keys have secret key material, but they are not keys, see
    /// `dummy_secret`: refusing them does not depend on the
    /// cryptographic backend.  The same keys as v6 keys are accepted.
    #[test]
    fn rfc9980_key_version_binding_signers() -> openpgp::Result<()> {
        use key_version_binding::*;

        let refused = RNP_ERROR_NO_SUITABLE_KEY.as_u32();
        for algo in ALGORITHMS {
            let id = u8::from(algo);
            for version in [4, 6] {
                // Primary keys, with a user ID and no self-signature.
                let key: Key<PublicParts, openpgp::packet::key::PrimaryRole> =
                    if version == 4 {
                        v4_primary_key_without_signature(algo)?
                            .primary_key().key().clone()
                    } else {
                        Key6::new(std::time::SystemTime::now()
                                  - std::time::Duration::new(60, 0),
                                  algo, dummy_public_key(algo))?.into()
                    };
                let (key, _) = key.add_secret(dummy_secret(algo));
                let cert = Cert::try_from(vec![
                    Packet::SecretKey(key),
                    Packet::from(UserID::from(USERID)),
                ])?;
                assert_eq!(cert.primary_key().key().version(), version);

                // RFC 9980, Section 3.5, Sections 4.3.2, 5.3.2, and
                // 6.2.2.
                let expected = if version == 4 { refused } else { OK };
                let ctx = ctx_with_certs(&[&cert]);
                assert_eq!(add_signature(ctx, &cert.fingerprint()),
                           (expected, expected),
                           "v{} primary key, {} ({})", version, algo, id);
                rnp_try!(rnp_ffi_destroy(ctx));

                // Subkeys, with a binding signature by a classic
                // primary key.
                let (cert, fp) = cert_with_subkey(version, algo)?;
                let subkey = cert.keys().subkeys().next().unwrap().key()
                    .clone();
                assert_eq!(subkey.fingerprint(), fp);
                let (subkey, _) = subkey.add_secret(dummy_secret(algo));
                let (cert, _) =
                    cert.insert_packets(Packet::SecretSubkey(subkey))?;
                assert!(cert.keys().subkeys().next().unwrap().key()
                        .has_secret());

                // RFC 9980, Sections 3.5 and 4.3.2: ML-KEM-768+X25519
                // is allowed in v4 subkeys.  It cannot sign, but it
                // is not refused here, like any other encryption
                // subkey.
                let expected = if version == 4 && id != 35 {
                    refused
                } else {
                    OK
                };
                let ctx = ctx_with_certs(&[&cert]);
                assert_eq!(add_signature(ctx, &fp), (expected, expected),
                           "v{} subkey, {} ({})", version, algo, id);
                rnp_try!(rnp_ffi_destroy(ctx));
            }
        }
        Ok(())
    }

    /// A v4 key with real key material of one of the signature
    /// algorithms of RFC 9980 and a valid self-signature cannot sign
    /// through RNP's interface.  Before, it made v4 signatures.
    ///
    /// Making such a key requires a cryptographic backend that
    /// supports the algorithm.  With the other backends, this only
    /// tests that we cannot make one.
    #[test]
    fn rfc9980_v4_key_does_not_sign() -> openpgp::Result<()> {
        use key_version_binding::*;

        let refused = RNP_ERROR_NO_SUITABLE_KEY.as_u32();
        for algo in FAST_SIGNATURE_ALGORITHMS {
            if ! algo.is_supported() {
                assert!(v4_cert_with_primary_key(algo).is_err());
                eprintln!("{} is not supported by the cryptographic \
                           backend, not testing a v4 key", algo);
                continue;
            }

            let cert = v4_cert_with_primary_key(algo)?;
            assert!(cert.is_tsk());
            let ctx = ctx_with_certs(&[&cert]);
            assert_eq!(add_signature(ctx, &cert.fingerprint()),
                       (refused, refused), "{}", algo);

            let key = locate(ctx, &cert.fingerprint());
            for mode in [Mode::Detached, Mode::DetachedArmored,
                         Mode::Cleartext]
            {
                assert_eq!(sign(ctx, &[key], mode, Some("SHA256"), None),
                           Err(refused), "{} {:?}", algo, mode);
            }
            rnp_try!(rnp_key_handle_destroy(key));
            rnp_try!(rnp_ffi_destroy(ctx));
        }
        Ok(())
    }

    /// A password-protected v6 key signs, and decrypts what is
    /// encrypted to it, when Thunderbird found it by user ID, or a
    /// subkey through its primary key.
    ///
    /// The key material of a v6 key is usually protected using AEAD
    /// (S2K usage octet 253), and Sequoia decrypts it only if it
    /// knows whether the key is a primary key or a subkey.  These
    /// handles had lost that, and the right password was reported as
    /// a wrong one (F155 of the project's status).
    #[test]
    fn protected_v6_key() -> openpgp::Result<()> {
        use openpgp::cert::{
            CipherSuite,
            amalgamation::key::PrimaryKey,
        };
        use openpgp::types::KeyFlags;
        use crate::{
            rnp_ffi_set_pass_provider,
            key::rnp_key_get_subkey_at,
            op_verify::tests::{
                Passwords,
                password_cb,
            },
            testdata::protection::protect_cheaply,
        };

        let userid = "Bob <bob@example.org>";
        let password = "bob's password";
        let (bob, _) = CertBuilder::new()
            .set_profile(openpgp::Profile::RFC9580)?
            .set_cipher_suite(CipherSuite::Cv25519)
            .set_primary_key_flags(KeyFlags::empty()
                                   .set_signing().set_certification())
            .add_userid(userid)
            .add_signing_subkey()
            .add_transport_encryption_subkey()
            .generate()?;
        let mut packets: Vec<Packet> = Vec::new();
        for ka in bob.keys().secret() {
            assert_eq!(ka.key().version(), 6);
            let key = protect_cheaply(ka.key().clone(), &password.into());
            packets.push(if ka.primary() {
                key.role_into_primary().into()
            } else {
                key.role_into_subordinate().into()
            });
        }
        let protected = bob.clone().insert_packets(packets)?.0;
        assert!(protected.keys().secret()
                .all(|ka| ka.key().secret().is_encrypted()));

        let ctx = ctx_with_certs(&[&protected]);
        let mut passwords = Passwords { password: Some(password), calls: 0 };
        rnp_try!(rnp_ffi_set_pass_provider(
            ctx, password_cb, &mut passwords as *mut _ as *mut c_void));

        let userid_c = std::ffi::CString::new(userid).unwrap();
        let mut primary: *mut RnpKey = null_mut();
        rnp_try!(rnp_locate_key(ctx,
                                b"userid\x00".as_ptr() as *const c_char,
                                userid_c.as_ptr(),
                                &mut primary as *mut *mut _));
        assert!(! primary.is_null());
        let (index, signing) = bob.keys().subkeys().enumerate()
            .find(|(_, ka)| ka.key().pk_algo().for_signing()).unwrap();
        let signing_fp = signing.key().fingerprint();
        let mut subkey: *mut RnpKey = null_mut();
        rnp_try!(rnp_key_get_subkey_at(primary, index, &mut subkey));
        assert_eq!(unsafe { &*subkey }.fingerprint(), signing_fp);
        let by_fp = locate(ctx, &signing_fp);

        for (how, key) in [("userid", primary), ("subkey_at", subkey),
                           ("fingerprint", by_fp)]
        {
            // The right password, once.
            passwords.password = Some(password);
            passwords.calls = 0;
            let output = sign(ctx, &[key], Mode::Detached, None, None)
                .expect(how);
            assert_eq!(passwords.calls, 1, "{}", how);
            assert_eq!(verify_ffi(ctx, &output, Mode::Detached),
                       (OK, vec![OK]), "{}", how);
            let (good, bad) =
                verify(&output, Mode::Detached, vec![bob.clone()], None)?;
            assert_eq!((good.len(), bad), (1, 0), "{}", how);

            // A wrong password does not sign.
            passwords.password = Some("not bob's password");
            assert!(sign(ctx, &[key], Mode::Detached, None, None).is_err(),
                    "{}", how);
        }

        // Encrypted to Bob, and signed by his primary key, which was
        // found by user ID.  Decrypting it asks for the password of
        // the encryption subkey.
        passwords.password = Some(password);
        let output = sign(ctx, &[primary], Mode::EncryptAndSign, None,
                          Some(primary)).unwrap();
        let (good, bad) = verify(&output, Mode::EncryptAndSign,
                                 vec![bob.clone()], Some(bob.clone()))?;
        assert_eq!((good.len(), bad), (1, 0));

        passwords.calls = 0;
        let outcome = execute(ctx, &output, None, None);
        assert_eq!(outcome.status, OK);
        assert_eq!(outcome.signatures, vec![OK]);
        assert_eq!(outcome.output, rfc9980::SIGNED_DATA);
        assert_eq!(passwords.calls, 1);

        passwords.password = Some("not bob's password");
        passwords.calls = 0;
        let outcome = execute(ctx, &output, None, None);
        assert_ne!(outcome.status, OK);
        assert!(outcome.output.is_empty());
        assert!(passwords.calls >= 1);

        for key in [primary, subkey, by_fp] {
            rnp_try!(rnp_key_handle_destroy(key));
        }
        rnp_try!(rnp_ffi_destroy(ctx));
        Ok(())
    }
}
