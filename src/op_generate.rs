use std::{
    time,
};

use libc::{
    c_char,
};

use sequoia_openpgp as openpgp;
use openpgp::{
    Cert,
    Fingerprint,
    Profile,
    crypto::{
        Password,
    },
    cert::{
        CertBuilder,
        CipherSuite,
    },
    packet::{
        Packet,
        UserID,
        Key,
        key::{
            Key4,
            Key6,
            UnspecifiedParts,
            UnspecifiedRole,
        },
        signature::{
            SignatureBuilder,
        },
    },
    types::{
        AEADAlgorithm,
        Curve,
        KeyFlags,
        PublicKeyAlgorithm,
        PublicKeyAlgorithmSpecification,
        SignatureType,
        SymmetricAlgorithm,
    },
};

use crate::{
    RnpContext,
    RnpResult,
    RnpPasswordFor,
    cstr_to_str,
    conversions::FromRnpId,
    key::RnpKey,
    op_sign::check_signing_key,
    error::*,
};

pub struct RnpOpGenerate<'a> {
    ctx: &'a mut RnpContext,
    mode: Mode,
    pk_algo: PublicKeyAlgorithm,
    curve: Option<Curve>,
    bits: Option<u32>,
    password: Option<Password>,
    expiration: Option<time::Duration>,
}

/// Returns how to generate a key using one of the algorithms of
/// RFC 9980, or `None` for any other algorithm.
fn rfc9980_algorithm(algo: PublicKeyAlgorithm)
                     -> Option<PublicKeyAlgorithmSpecification>
{
    use PublicKeyAlgorithm::*;
    use PublicKeyAlgorithmSpecification as S;

    // RFC 9980, Section 2.1, Tables 1 and 2.
    match algo {
        MLDSA65_Ed25519 => Some(S::mldsa65_ed25519()),
        MLDSA87_Ed448 => Some(S::mldsa87_ed448()),
        SLHDSA128s => Some(S::slhdsa128s()),
        SLHDSA128f => Some(S::slhdsa128f()),
        SLHDSA256s => Some(S::slhdsa256s()),
        MLKEM768_X25519 => Some(S::mlkem768_x25519()),
        MLKEM1024_X448 => Some(S::mlkem1024_x448()),
        _ => None,
    }
}

/// The AEAD ciphersuites that the certificates we generate using the
/// algorithms of RFC 9980 prefer.
///
/// A certificate that contains a post-quantum key should include the
/// pair AES-256 with OCB in the "Preferred AEAD Ciphersuites"
/// subpacket (RFC 9980, Section 7.1).  Like the preferred symmetric
/// algorithms that `CertBuilder` sets, AES-256 comes first and
/// AES-128 second.
const AEAD_CIPHERSUITES: [(SymmetricAlgorithm, AEADAlgorithm); 2] = [
    (SymmetricAlgorithm::AES256, AEADAlgorithm::OCB),
    (SymmetricAlgorithm::AES128, AEADAlgorithm::OCB),
];

/// Generates a certificate whose primary key uses one of the
/// signature algorithms of RFC 9980.
///
/// The keys of these algorithms are v6 keys (RFC 9980, Section 3.5).
/// The certificate has no subkeys.
fn generate_rfc9980_cert(algo: PublicKeyAlgorithmSpecification,
                         userids: &[UserID],
                         password: Option<&Password>,
                         expiration: Option<time::Duration>)
                         -> openpgp::Result<Cert>
{
    let mut builder = CertBuilder::new()
        .set_profile(Profile::RFC9580)?
        .set_signing_algorithm(algo)
        .set_primary_key_flags(KeyFlags::empty()
                               .set_signing().set_certification())
        .set_validity_period(expiration);

    for u in userids {
        builder = builder.add_userid_with(
            u.clone(),
            SignatureBuilder::new(SignatureType::PositiveCertification)
                .set_preferred_aead_ciphersuites(
                    AEAD_CIPHERSUITES.to_vec())?)?;
    }

    // The secret key material is protected below, after the primary
    // key has signed.
    let (cert, _) = builder.generate()?;

    // A v6 certificate keeps its preferences in the direct key
    // signature (RFC 9580, Section 10.1.1), and `CertBuilder` does
    // not let us add to that.  So we replace it with one that adds
    // the AEAD ciphersuites, and is otherwise the same.
    let mut signer = cert.primary_key().key().clone()
        .parts_into_secret()?.into_keypair()?;
    let packets = cert.into_tsk().into_packets()
        .map(|p| -> openpgp::Result<Packet> {
            match p {
                Packet::Signature(sig)
                    if sig.typ() == SignatureType::DirectKey =>
                {
                    let creation_time = sig.signature_creation_time()
                        .ok_or_else(|| anyhow::anyhow!(
                            "direct key signature without creation time"))?;
                    let hash_algo = sig.hash_algo();
                    Ok(SignatureBuilder::from(sig)
                       .set_signature_creation_time(creation_time)?
                       .set_hash_algo(hash_algo)
                       .set_preferred_aead_ciphersuites(
                           AEAD_CIPHERSUITES.to_vec())?
                       .sign_direct_key(&mut signer, None)?
                       .into())
                },
                Packet::SecretKey(key) => match password {
                    Some(p) => Ok(
                        crate::protection::encrypt_secret(key, p)?.into()),
                    None => Ok(key.into()),
                },
                Packet::SecretSubkey(key) => match password {
                    Some(p) => Ok(
                        crate::protection::encrypt_secret(key, p)?.into()),
                    None => Ok(key.into()),
                },
                p => Ok(p),
            }
        })
        .collect::<openpgp::Result<Vec<Packet>>>()?;

    Cert::from_packets(packets.into_iter())
}

enum Mode {
    PrimaryKey {
        userids: Vec<UserID>,
    },
    SubKey {
        version: u8,
        primary: Fingerprint,
    },
    Generated {
        key: Key<UnspecifiedParts, UnspecifiedRole>,
    },
}

#[no_mangle] pub unsafe extern "C"
fn rnp_op_generate_create(op: *mut *mut RnpOpGenerate,
                          ctx: *mut RnpContext,
                          alg: *const c_char)
                          -> RnpResult
{
    rnp_function!(rnp_op_generate_create, crate::TRACE);
    let op = assert_ptr_mut!(op);
    let ctx = assert_ptr_mut!(ctx);
    let alg = assert_str!(alg);

    let pk_algo = rnp_try!(PublicKeyAlgorithm::from_rnp_id(alg));
    use PublicKeyAlgorithm::*;
    #[allow(deprecated)]
    match pk_algo {
        RSAEncryptSign | DSA | ECDSA | EdDSA => (), // Ok.
        _ if rfc9980_algorithm(pk_algo)
            .map(|a| a.for_signing()).unwrap_or(false) =>
        {
            if ! pk_algo.is_supported() {
                warn!("public key algorithm not supported by the \
                       cryptographic backend: {}", pk_algo);
                rnp_return_status!(RNP_ERROR_NOT_SUPPORTED);
            }
        },
        _ => {
            warn!("public key algorithm unsupported or not signing-capable: {}",
                  pk_algo);
            rnp_return_status!(RNP_ERROR_BAD_PARAMETERS);
        },
    }

    *op = Box::into_raw(Box::new(RnpOpGenerate {
        ctx,
        mode: Mode::PrimaryKey {
            userids: Vec::new(),
        },
        pk_algo,
        curve: None,
        bits: None,
        password: None,
        expiration: None,
    }));
    rnp_success!()
}

#[no_mangle] pub unsafe extern "C"
fn rnp_op_generate_subkey_create(op: *mut *mut RnpOpGenerate,
                                 ctx: *mut RnpContext,
                                 primary: *const RnpKey,
                                 alg: *const c_char)
                                 -> RnpResult
{
    rnp_function!(rnp_op_generate_subkey_create, crate::TRACE);
    let op = assert_ptr_mut!(op);
    let ctx = assert_ptr_mut!(ctx);
    let primary = assert_ptr_ref!(primary);
    let alg = assert_str!(alg);

    let pk_algo = rnp_try!(PublicKeyAlgorithm::from_rnp_id(alg));

    // The primary key signs the binding signature.  Sequoia does not
    // ask the policy when it signs, so we refuse a primary key that
    // violates the key version binding of RFC 9980.
    if let Err(e) = check_signing_key(primary) {
        warn!("primary key cannot sign: {}", e);
        rnp_return_status!(RNP_ERROR_BAD_PARAMETERS);
    }

    if rfc9980_algorithm(pk_algo).is_some() {
        // A subkey has the version of its primary key (RFC 9580,
        // Sections 10.1.1 and 10.1.3), so this decides whether the
        // algorithm may be used (RFC 9980, Section 3.5).
        if let Err(e) = crate::policy::check_key_version_binding(
            primary.version(), pk_algo, false)
        {
            warn!("cannot add this subkey: {}", e);
            rnp_return_status!(RNP_ERROR_BAD_PARAMETERS);
        }

        if ! pk_algo.is_supported() {
            warn!("public key algorithm not supported by the \
                   cryptographic backend: {}", pk_algo);
            rnp_return_status!(RNP_ERROR_NOT_SUPPORTED);
        }
    }

    *op = Box::into_raw(Box::new(RnpOpGenerate {
        ctx: &mut *ctx,
        mode: Mode::SubKey {
            version: (*primary).version(),
            primary: (*primary).fingerprint(),
        },
        pk_algo,
        curve: None,
        bits: None,
        password: None,
        expiration: None,
    }));
    rnp_success!()
}

#[no_mangle] pub unsafe extern "C"
fn rnp_op_generate_destroy(op: *mut RnpOpGenerate) -> RnpResult {
    rnp_function!(rnp_op_generate_destroy, crate::TRACE);
    arg!(op);

    if ! op.is_null() {
        drop(Box::from_raw(op));
    }
    rnp_success!()
}

#[no_mangle] pub unsafe extern "C"
fn rnp_op_generate_execute(op: *mut RnpOpGenerate) -> RnpResult {
    rnp_function!(rnp_op_generate_execute, crate::TRACE);
    let op = assert_ptr_mut!(op);

    fn f(op: &mut RnpOpGenerate) -> openpgp::Result<()> {
        let generated_key;

        match &op.mode {
            Mode::PrimaryKey { userids }
                if rfc9980_algorithm(op.pk_algo).is_some() =>
            {
                let cert = generate_rfc9980_cert(
                    rfc9980_algorithm(op.pk_algo).expect("checked above"),
                    userids, op.password.as_ref(), op.expiration)?;
                generated_key = cert.primary_key().key().clone()
                    .parts_into_unspecified()
                    .role_into_unspecified();
                op.ctx.certs.write().insert(cert);
            },
            Mode::PrimaryKey { userids } => {
                use PublicKeyAlgorithm::*;
                use CipherSuite::*;
                use Curve::*;
                let cs = match op.pk_algo {
                    RSAEncryptSign => match op.bits {
                        None => RSA3k,
                        Some(n) if n <= 2048 => RSA2k,
                        Some(n) if n <= 3072 => RSA3k,
                        _ => RSA4k,
                    },
                    ECDSA => match op.curve {
                        None => P256,
                        Some(NistP256) => P256,
                        Some(NistP384) => P384,
                        Some(NistP521) => P521,
                        Some(_) =>
                        // XXX: we could support more exotic curves here
                            return Err(anyhow::anyhow!("not supported")),
                    },
                    EdDSA => CipherSuite::Cv25519,
                    _ => return Err(anyhow::anyhow!("not a suitable algorithm")),
                };

                let mut builder = CertBuilder::new()
                    .set_cipher_suite(cs)
                    .set_primary_key_flags(KeyFlags::empty()
                                           .set_signing().set_certification())
                    .set_password(op.password.clone())
                    .set_validity_period(op.expiration);

                for u in userids {
                    builder = builder.add_userid(u.clone());
                }

                let (cert, _) = builder.generate()?;
                generated_key = cert.primary_key().key().clone()
                    .parts_into_unspecified()
                    .role_into_unspecified();
                op.ctx.certs.write().insert(cert);
            },
            Mode::SubKey { version, primary } => {
                use PublicKeyAlgorithm::*;
                use openpgp::packet::key::SubordinateRole;
                let mut key: Key<_, SubordinateRole> = match op.pk_algo {
                    RSAEncryptSign => {
                        let bits = match op.bits {
                            None => 3072,
                            Some(n) if n <= 2048 => 2048,
                            Some(n) if n <= 3072 => 3072,
                            _ => 4096,
                        };

                        match version {
                            4 => Key4::generate_rsa(bits)?.into(),
                            6 | _ => Key6::generate_rsa(bits)?.into(),
                        }
                    },
                    ECDH => match version {
                        4 => Key4::generate_ecc(
                            false,
                            op.curve.take().unwrap_or(Curve::Cv25519))?.into(),
                        6 | _ => Key6::generate_ecc(
                            false,
                            op.curve.take().unwrap_or(Curve::Cv25519))?.into(),
                    },
                    // The version is checked against RFC 9980,
                    // Section 3.5 in rnp_op_generate_subkey_create.
                    algo => match rfc9980_algorithm(algo) {
                        Some(algo) => algo.generate_key(match version {
                            4 => Profile::RFC4880,
                            6 | _ => Profile::RFC9580,
                        })?.role_into_subordinate(),
                        None => return Err(
                            anyhow::anyhow!("not a suitable algorithm")),
                    },
                };

                // We don't want to (and actually can't) hold the key
                // store lock around the decrypt_key_for: if we prompt
                // the user for a password, it could take a while.
                let cert = op.ctx.certs.read().by_primary_fp(primary)
                    .ok_or_else(|| anyhow::anyhow!("key not found"))?
                    .clone();

                // A subkey using one of the signature algorithms of
                // RFC 9980 is a signing subkey, like in RNP.  It
                // needs a primary key binding signature, which it
                // makes before its secret is protected.
                let signing = rfc9980_algorithm(op.pk_algo)
                    .map(|a| a.for_signing()).unwrap_or(false);
                let backsig = if signing {
                    let mut subkey_signer = key.clone().into_keypair()?;
                    Some(SignatureBuilder::new(SignatureType::PrimaryKeyBinding)
                         .sign_primary_key_binding(
                             &mut subkey_signer, cert.primary_key().key(),
                             &key)?)
                } else {
                    None
                };

                if let Some(p) = op.password.as_ref() {
                    key = crate::protection::encrypt_secret(key, p)?;
                }

                // Keep the key's role: Sequoia needs it to decrypt
                // secret key material that is protected using AEAD
                // (S2K usage octet 253), as v6 keys usually are.
                // `role_into_unspecified` would forget it.
                let primary_key = cert.primary_key().key()
                    .role_as_unspecified().clone()
                    .parts_into_secret()?;

                let primary_key = op.ctx.decrypt_key_for(
                    Some(&cert),
                    primary_key,
                    RnpPasswordFor::AddSubkey)?;

                let mut signer = primary_key.into_keypair()?;
                let mut binding =
                    SignatureBuilder::new(SignatureType::SubkeyBinding)
                    .set_key_flags(if signing {
                        KeyFlags::empty().set_signing()
                    } else {
                        KeyFlags::empty()
                            .set_storage_encryption()
                            .set_transport_encryption()
                    })?
                    .set_key_validity_period(op.expiration)?;
                if let Some(backsig) = backsig {
                    binding = binding.set_embedded_signature(backsig)?;
                }
                let binding = key.bind(&mut signer, &cert, binding)?;

                op.ctx.certs.write()
                    .insert(cert.insert_packets(vec![Packet::from(key.clone()),
                                                      binding.into()])?.0);
                generated_key =
                    key.parts_into_unspecified().role_into_unspecified();
            },
            Mode::Generated { .. } => {
                return Err(anyhow::anyhow!("key already generated"));
            },
        }

        op.mode = Mode::Generated { key: generated_key, };
        Ok(())
    }

    rnp_return_status!(if let Err(e) = f(&mut *op) {
        log!("sequoia-octopus: failed to generate key: {}", e);
        RNP_ERROR_GENERIC
    } else {
        RNP_SUCCESS
    })
}

#[no_mangle] pub unsafe extern "C"
fn rnp_op_generate_get_key(op: *mut RnpOpGenerate,
                           key: *mut *mut RnpKey)
                           -> RnpResult {
    rnp_function!(rnp_op_generate_get_key, crate::TRACE);
    let op = assert_ptr_mut!(op);
    let key = assert_ptr_mut!(key);
    let key_out = key;

    rnp_return_status!(match &op.mode {
        Mode::Generated { key } => {
            *key_out =
                Box::into_raw(Box::new(RnpKey::without_cert(op.ctx, key.clone())));
            RNP_SUCCESS
        },
        _ => RNP_ERROR_BAD_PARAMETERS,
    })
}

#[no_mangle] pub unsafe extern "C"
fn rnp_op_generate_set_protection_password(op: *mut RnpOpGenerate,
                                           password: *const c_char)
                                           -> RnpResult {
    rnp_function!(rnp_op_generate_set_protection_password, crate::TRACE);
    let op = assert_ptr_mut!(op);
    assert_ptr!(password);
    (*op).password = Some(rnp_try!(cstr_to_str(password)).to_string().into());
    rnp_success!()
}

#[no_mangle] pub unsafe extern "C"
fn rnp_op_generate_set_userid(op: *mut RnpOpGenerate,
                              userid: *const c_char)
                              -> RnpResult {
    rnp_function!(rnp_op_generate_set_userid, crate::TRACE);
    let op = assert_ptr_mut!(op);
    let userid = assert_str!(userid);

    rnp_return_status!(match (*op).mode {
        Mode::PrimaryKey { ref mut userids } => {
            userids.push(userid.into());
            RNP_SUCCESS
        },
        _ => RNP_ERROR_BAD_PARAMETERS,
    })
}

#[no_mangle] pub unsafe extern "C"
fn rnp_op_generate_set_bits(op: *mut RnpOpGenerate,
                            bits: u32)
                            -> RnpResult {
    rnp_function!(rnp_op_generate_set_bits, crate::TRACE);
    let op = assert_ptr_mut!(op);
    arg!(bits);
    // Like RNP: the algorithms of RFC 9980 have no size to choose.
    if rfc9980_algorithm((*op).pk_algo).is_some() {
        warn!("{} has no size in bits to set", (*op).pk_algo);
        rnp_return_status!(RNP_ERROR_BAD_PARAMETERS);
    }
    (*op).bits = Some(bits);
    rnp_success!()
}

#[no_mangle] pub unsafe extern "C"
fn rnp_op_generate_set_curve(op: *mut RnpOpGenerate,
                             curve: *const c_char)
                            -> RnpResult {
    rnp_function!(rnp_op_generate_set_curve, crate::TRACE);
    let op = assert_ptr_mut!(op);
    let curve = assert_str!(curve);
    // Like RNP: the algorithms of RFC 9980 have no curve to choose.
    if rfc9980_algorithm((*op).pk_algo).is_some() {
        warn!("{} has no curve to set", (*op).pk_algo);
        rnp_return_status!(RNP_ERROR_BAD_PARAMETERS);
    }
    (*op).curve = Some(rnp_try!(Curve::from_rnp_id(curve)));
    rnp_success!()
}

/// Asks for a v6 key.
///
/// This is RNP's way to ask for a v6 key (RFC 9580).  We generate v6
/// keys only where RFC 9980 requires them, and there we do so whether
/// this is called or not: for a primary key using one of the
/// signature algorithms of RFC 9980 (Section 3.5), and for a subkey of
/// a v6 primary key, because a subkey has the version of its primary
/// key (RFC 9580, Sections 10.1.1 and 10.1.3).  So this only checks
/// that the key will be a v6 key.
#[no_mangle] pub unsafe extern "C"
fn rnp_op_generate_set_v6_key(op: *mut RnpOpGenerate) -> RnpResult {
    rnp_function!(rnp_op_generate_set_v6_key, crate::TRACE);
    let op = assert_ptr_mut!(op);

    rnp_return_status!(match &op.mode {
        Mode::PrimaryKey { .. } =>
            if rfc9980_algorithm(op.pk_algo).is_some() {
                RNP_SUCCESS
            } else {
                warn!("generating a v6 key using {} is not implemented",
                      op.pk_algo);
                RNP_ERROR_NOT_SUPPORTED
            },
        Mode::SubKey { version: 6, .. } => RNP_SUCCESS,
        Mode::SubKey { version, .. } => {
            warn!("a subkey of a v{} key must be a v{} key", version, version);
            RNP_ERROR_BAD_PARAMETERS
        },
        Mode::Generated { .. } => RNP_ERROR_BAD_PARAMETERS,
    })
}

#[no_mangle] pub unsafe extern "C"
fn rnp_op_generate_set_expiration(op: *mut RnpOpGenerate,
                                  expiration: u32)
                                  -> RnpResult {
    rnp_function!(rnp_op_generate_set_expiration, crate::TRACE);
    let op = assert_ptr_mut!(op);
    arg!(expiration);
    (*op).expiration = Some(time::Duration::new(expiration as u64, 0));
    rnp_success!()
}

#[cfg(test)]
mod tests {
    use std::ffi::CString;
    use std::ptr::null_mut;

    use libc::{
        c_void,
        size_t,
    };

    use super::*;

    use openpgp::{
        crypto::{
            Decryptor,
            SessionKey,
        },
        packet::Signature,
        parse::Parse,
        policy::{
            Policy,
            StandardPolicy,
        },
        serialize::SerializeInto,
        types::HashAlgorithm,
    };

    use crate::{
        rnp_ffi_destroy,
        rnp_ffi_set_pass_provider,
        key::{
            rnp_key_get_version,
            rnp_key_handle_destroy,
            rnp_locate_key,
        },
        op_verify::tests::ctx_with_certs,
        policy::{
            OctopusPolicy,
            check_signature,
        },
        testdata::{
            key_version_binding,
            rfc9980::backend_has_rfc9980,
            signatures::can_sign_using,
        },
    };

    const OK: RnpResult = RNP_SUCCESS.as_u32();

    macro_rules! rnp_try {
        ($e: expr) => {{
            let r = unsafe { $e };
            assert_eq!(r, OK);
        }}
    }

    /// The signature algorithms of RFC 9980, Section 2.1, Table 1,
    /// with RNP's names and the ML-KEM composite that Thunderbird
    /// will pair them with (answer 10b).
    const SIGNATURE_ALGORITHMS: [(PublicKeyAlgorithm, &str, &str); 5] = [
        (PublicKeyAlgorithm::MLDSA65_Ed25519,
         "ML-DSA-65+ED25519", "ML-KEM-768+X25519"),
        (PublicKeyAlgorithm::MLDSA87_Ed448,
         "ML-DSA-87+ED448", "ML-KEM-1024+X448"),
        (PublicKeyAlgorithm::SLHDSA128s,
         "SLH-DSA-SHAKE-128s", "ML-KEM-768+X25519"),
        (PublicKeyAlgorithm::SLHDSA128f,
         "SLH-DSA-SHAKE-128f", "ML-KEM-768+X25519"),
        (PublicKeyAlgorithm::SLHDSA256s,
         "SLH-DSA-SHAKE-256s", "ML-KEM-1024+X448"),
    ];

    const USERID: &str = "Alice <alice@example.org>";

    /// One year.
    const EXPIRATION: u32 = 365 * 24 * 60 * 60;

    fn c(s: &str) -> CString {
        CString::new(s).unwrap()
    }

    /// The password callback: returns the password in the cookie, if
    /// any, and counts the calls.
    struct Passwords {
        password: Option<&'static str>,
        calls: usize,
    }

    unsafe extern "C" fn password_cb(_ctx: *mut RnpContext,
                                     cookie: *mut c_void,
                                     _key: *const RnpKey,
                                     _pgp_context: *const c_char,
                                     buf: *mut c_char,
                                     buf_len: size_t)
                                     -> bool {
        let passwords = &mut *(cookie as *mut Passwords);
        passwords.calls += 1;
        if let Some(password) = passwords.password {
            assert!(password.len() < buf_len);
            std::ptr::copy_nonoverlapping(
                password.as_ptr(), buf as *mut u8, password.len());
            *buf.add(password.len()) = 0;
            true
        } else {
            false
        }
    }

    fn locate(ctx: *mut RnpContext, fp: &Fingerprint) -> *mut RnpKey {
        let fp = c(&fp.to_hex());
        let mut key: *mut RnpKey = null_mut();
        rnp_try!(rnp_locate_key(ctx, c("fingerprint").as_ptr(), fp.as_ptr(),
                                &mut key as *mut *mut _));
        assert!(! key.is_null());
        key
    }

    /// Runs the operation like Thunderbird does: the user ID (for a
    /// primary key), the password, the expiration, execute, get the
    /// key.  Returns the key's fingerprint and its version as
    /// `rnp_key_get_version` reports it.
    ///
    /// Destroys the operation.
    fn execute(op: *mut RnpOpGenerate, primary: bool,
               password: Option<&str>)
               -> std::result::Result<(Fingerprint, u32), RnpResult>
    {
        let run = || -> std::result::Result<(Fingerprint, u32), RnpResult> {
            unsafe {
                if primary {
                    let r = rnp_op_generate_set_userid(
                        op, c(USERID).as_ptr());
                    if r != OK { return Err(r); }
                }
                if let Some(p) = password {
                    let r = rnp_op_generate_set_protection_password(
                        op, c(p).as_ptr());
                    if r != OK { return Err(r); }
                }
                let r = rnp_op_generate_set_expiration(op, EXPIRATION);
                if r != OK { return Err(r); }
                let r = rnp_op_generate_execute(op);
                if r != OK { return Err(r); }
                let mut key: *mut RnpKey = null_mut();
                let r = rnp_op_generate_get_key(op, &mut key as *mut _);
                if r != OK { return Err(r); }
                let fp = (*key).fingerprint();
                let mut version = 0;
                assert_eq!(rnp_key_get_version(key, &mut version), OK);
                assert_eq!(rnp_key_handle_destroy(key), OK);
                Ok((fp, version))
            }
        };
        let result = run();
        rnp_try!(rnp_op_generate_destroy(op));
        result
    }

    /// Generates a primary key using the named algorithm, calling
    /// `rnp_op_generate_set_v6_key` if `v6` is set.
    fn generate_primary(ctx: *mut RnpContext, alg: &str, v6: bool,
                        password: Option<&str>)
                        -> std::result::Result<(Fingerprint, u32), RnpResult>
    {
        let mut op: *mut RnpOpGenerate = null_mut();
        let r = unsafe {
            rnp_op_generate_create(&mut op, ctx, c(alg).as_ptr())
        };
        if r != OK {
            assert!(op.is_null());
            return Err(r);
        }
        if v6 {
            let r = unsafe { rnp_op_generate_set_v6_key(op) };
            if r != OK {
                rnp_try!(rnp_op_generate_destroy(op));
                return Err(r);
            }
        }
        execute(op, true, password)
    }

    /// Generates a subkey of the given primary key using the named
    /// algorithm, calling `rnp_op_generate_set_v6_key` if `v6` is
    /// set.
    fn generate_subkey(ctx: *mut RnpContext, primary: &Fingerprint,
                       alg: &str, v6: bool, password: Option<&str>)
                       -> std::result::Result<(Fingerprint, u32), RnpResult>
    {
        let primary = locate(ctx, primary);
        let mut op: *mut RnpOpGenerate = null_mut();
        let r = unsafe {
            rnp_op_generate_subkey_create(&mut op, ctx, primary,
                                          c(alg).as_ptr())
        };
        rnp_try!(rnp_key_handle_destroy(primary));
        if r != OK {
            return Err(r);
        }
        if v6 {
            let r = unsafe { rnp_op_generate_set_v6_key(op) };
            if r != OK {
                rnp_try!(rnp_op_generate_destroy(op));
                return Err(r);
            }
        }
        execute(op, false, password)
    }

    fn cert(ctx: *mut RnpContext, fp: &Fingerprint) -> Cert {
        unsafe { (*ctx).certs.read().by_primary_fp(fp).unwrap().clone() }
    }

    /// Checks that the signature carries the preferences of RFC 9980,
    /// Section 7.1.
    fn check_preferences(sig: &Signature) {
        assert_eq!(sig.preferred_aead_ciphersuites(),
                   Some(&AEAD_CIPHERSUITES[..]));
        assert_eq!(sig.preferred_symmetric_algorithms(),
                   Some(&[SymmetricAlgorithm::AES256,
                          SymmetricAlgorithm::AES128][..]));
        let features = sig.features().unwrap();
        assert!(features.supports_seipdv1());
        assert!(features.supports_seipdv2());
    }

    /// Checks what RFC 9980 and RFC 9580 require of every signature
    /// in a certificate we generated, and returns the number of
    /// signatures checked.
    fn check_signatures(cert: &Cert) -> usize {
        let mut n = 0;
        for sig in cert.clone().into_packets()
            .filter_map(|p| match p {
                Packet::Signature(s) => Some(s),
                _ => None,
            })
        {
            let embedded: Vec<Signature> = sig.embedded_signatures()
                .cloned().collect();
            for s in std::iter::once(&sig).chain(embedded.iter()) {
                check_signature(s).unwrap();
                // A v6 key makes v6 signatures (RFC 9580, Section
                // 10.1.1).
                assert_eq!(s.version(),
                           cert.primary_key().key().version().max(4));
                // RFC 9980, Section 7.2, for binding signatures, and
                // for good measure for all.
                assert!(! matches!(s.hash_algo(),
                                   HashAlgorithm::MD5
                                   | HashAlgorithm::SHA1
                                   | HashAlgorithm::RipeMD));
                n += 1;
            }
        }
        n
    }

    /// Checks that the secret key material of the key works: it
    /// makes a signature that verifies, or it decrypts what was
    /// encrypted to it.
    fn check_key_works(key: &Key<openpgp::packet::key::SecretParts,
                                 UnspecifiedRole>,
                       password: Option<&str>) {
        let mut key = key.clone();
        if let Some(p) = password {
            assert!(key.secret().is_encrypted());
            assert!(key.clone().decrypt_secret(&"wrong".into()).is_err());
            key = key.decrypt_secret(&p.into()).unwrap();
        } else {
            assert!(! key.secret().is_encrypted());
        }
        let mut keypair = key.clone().into_keypair().unwrap();
        if key.pk_algo().for_signing() {
            let sig = SignatureBuilder::new(SignatureType::Binary)
                .set_hash_algo(HashAlgorithm::SHA256)
                .sign_message(&mut keypair, b"data").unwrap();
            assert_eq!(sig.version(), key.version());
            sig.clone().verify_message(&key, b"data").unwrap();
            check_signature(&sig).unwrap();
        } else {
            let sk = SessionKey::new(32).unwrap();
            let ciphertext = key.encrypt(&sk).unwrap();
            assert_eq!(keypair.decrypt(&ciphertext, None).unwrap(), sk);
        }
    }

    /// Generates certificates for the signature algorithms of
    /// RFC 9980 the way Thunderbird generates certificates: a primary
    /// key with a user ID, and an encryption subkey.
    #[test]
    fn rfc9980_generate() {
        let policy = OctopusPolicy::default();
        let standard = StandardPolicy::new();

        let mut generated = Vec::new();
        let mut refused = Vec::new();
        for (algo, name, kem) in SIGNATURE_ALGORITHMS {
            let kem_algo = PublicKeyAlgorithm::from_rnp_id(kem).unwrap();
            for (v6, password) in [(true, None), (false, Some("secret"))] {
                let ctx = ctx_with_certs(&[]);
                let mut passwords = Passwords {
                    password: password, calls: 0,
                };
                rnp_try!(rnp_ffi_set_pass_provider(
                    ctx, password_cb,
                    &mut passwords as *mut _ as *mut c_void));

                if ! can_sign_using(algo) {
                    // Without the algorithm the operation is refused
                    // when it is created.  (Slow algorithms are not
                    // generated in a debug build with RustCrypto.)
                    if ! algo.is_supported() {
                        assert_eq!(generate_primary(ctx, name, v6, password),
                                   Err(RNP_ERROR_NOT_SUPPORTED.as_u32()));
                        if v6 {
                            refused.push(u8::from(algo));
                        }
                    }
                    rnp_try!(rnp_ffi_destroy(ctx));
                    continue;
                }

                // Whether rnp_op_generate_set_v6_key is called or
                // not, these are v6 keys (RFC 9980, Section 3.5).
                let (fp, version) =
                    generate_primary(ctx, name, v6, password).unwrap();
                assert_eq!(version, 6);
                assert_eq!(fp.as_bytes().len(), 32);
                // Thunderbird calls rnp_op_generate_set_v6_key for
                // the subkey too, but it is a v6 key either way
                // (RFC 9580, Section 10.1.1).
                let (sub_fp, version) =
                    generate_subkey(ctx, &fp, kem, v6, password).unwrap();
                assert_eq!(version, 6);
                // Adding the subkey asked for the primary key's
                // password, once.
                assert_eq!(passwords.calls,
                           if password.is_some() { 1 } else { 0 });

                let cert = cert(ctx, &fp);
                rnp_try!(rnp_ffi_destroy(ctx));

                // The primary key.
                let primary = cert.primary_key();
                assert_eq!(primary.key().pk_algo(), algo);
                assert_eq!(primary.key().version(), 6);
                assert_eq!(cert.keys().count(), 2);
                assert_eq!(cert.userids().count(), 1);
                let dk: Vec<_> = primary.self_signatures().collect();
                assert_eq!(dk.len(), 1);
                assert_eq!(dk[0].typ(), SignatureType::DirectKey);
                check_preferences(dk[0]);
                assert_eq!(dk[0].key_flags(),
                           Some(KeyFlags::empty()
                                .set_signing().set_certification()));
                let uid = cert.userids().next().unwrap();
                assert_eq!(uid.userid().value(), USERID.as_bytes());
                check_preferences(uid.self_signatures().next().unwrap());

                // The subkey.
                let subkey = cert.keys().subkeys().next().unwrap();
                assert_eq!(subkey.key().fingerprint(), sub_fp);
                assert_eq!(subkey.key().pk_algo(), kem_algo);
                assert_eq!(subkey.key().version(), 6);
                assert_eq!(subkey.self_signatures().next().unwrap()
                           .key_flags(),
                           Some(KeyFlags::empty()
                                .set_storage_encryption()
                                .set_transport_encryption()));

                // Three signatures: the direct key signature, the user
                // ID binding, the subkey binding, and nothing else.
                assert_eq!(check_signatures(&cert), 3);

                // Valid, with the expiration, under our policy and
                // Sequoia's.
                for p in [&policy as &dyn Policy, &standard] {
                    let vc = cert.with_policy(p, None).unwrap();
                    assert!(vc.primary_key().key_expiration_time()
                            .is_some());
                    assert_eq!(vc.keys().for_signing()
                               .map(|k| k.key().fingerprint())
                               .collect::<Vec<_>>(), vec![fp.clone()]);
                    assert_eq!(vc.keys().for_transport_encryption()
                               .map(|k| k.key().fingerprint())
                               .collect::<Vec<_>>(), vec![sub_fp.clone()]);
                }

                // The secret key material works, and is protected
                // if we asked for it.
                for key in cert.keys().secret() {
                    check_key_works(key.key(), password);
                }

                // What we store, we read back.
                let tsk = cert.as_tsk().to_vec().unwrap();
                assert_eq!(Cert::from_bytes(&tsk).unwrap(), cert);
                if v6 {
                    generated.push(u8::from(algo));
                }
            }
        }

        eprintln!("generated: {:?}, refused: {:?}", generated, refused);
        let openssl = openpgp::crypto::backend().starts_with("OpenSSL");
        match backend_has_rfc9980() {
            Some(true) if openssl => {
                assert_eq!(generated, vec![30, 31, 32, 33, 34]);
            },
            Some(true) => {
                assert_eq!(generated, vec![30, 31, 33]);
            },
            _ => {
                // Not a backend that we know has them: each algorithm
                // was either generated or refused, none was skipped.
                let mut all = generated.clone();
                all.extend_from_slice(&refused);
                all.sort();
                assert_eq!(all, vec![30, 31, 32, 33, 34]);
            },
        }
    }

    /// A signing subkey using a signature algorithm of RFC 9980, and
    /// every ML-KEM composite as a subkey of a v6 primary key.
    #[test]
    fn rfc9980_generate_subkeys() {
        let policy = OctopusPolicy::default();
        let algo = PublicKeyAlgorithm::MLDSA65_Ed25519;
        if ! can_sign_using(algo) {
            assert_ne!(backend_has_rfc9980(), Some(true));
            return;
        }

        let ctx = ctx_with_certs(&[]);
        let (fp, _) =
            generate_primary(ctx, "ML-DSA-65+ED25519", true, None).unwrap();
        let mut subkeys = Vec::new();
        for (name, v6) in [("ML-DSA-65+Ed25519", false),
                           ("SLH-DSA-SHAKE-128f", true),
                           ("ML-KEM-768+X25519", false),
                           ("ML-KEM-1024+X448", true)] {
            let (sub_fp, version) =
                generate_subkey(ctx, &fp, name, v6, None).unwrap();
            assert_eq!(version, 6, "{}", name);
            subkeys.push((sub_fp, PublicKeyAlgorithm::from_rnp_id(name)
                          .unwrap()));
        }
        let cert = cert(ctx, &fp);
        rnp_try!(rnp_ffi_destroy(ctx));

        // Direct key, user ID, four bindings, and two primary key
        // bindings embedded in the bindings of the signing subkeys.
        assert_eq!(check_signatures(&cert), 8);
        let vc = cert.with_policy(&policy, None).unwrap();
        for (sub_fp, algo) in subkeys {
            let ka = vc.keys().subkeys()
                .find(|k| k.key().fingerprint() == sub_fp).unwrap();
            assert_eq!(ka.key().pk_algo(), algo);
            assert_eq!(ka.key().version(), 6);
            if algo.for_signing() {
                // Like RNP: a signing subkey.  The binding embeds a
                // valid primary key binding signature, else the
                // subkey would not be valid for signing.
                assert_eq!(ka.key_flags(),
                           Some(KeyFlags::empty().set_signing()));
                assert!(ka.binding_signature().embedded_signatures()
                        .next().is_some());
                assert!(ka.for_signing());
            } else {
                assert!(ka.for_transport_encryption());
                assert!(ka.for_storage_encryption());
                assert!(! ka.for_signing());
            }
            check_key_works(&ka.key().clone().parts_into_secret().unwrap()
                            .role_as_unspecified(), None);
        }
    }

    /// The one v4 case of RFC 9980: an ML-KEM-768+X25519 encryption
    /// subkey of a v4 certificate, as Thunderbird's experimental code
    /// adds it.  And what may not be added to a v4 certificate.
    #[test]
    fn rfc9980_generate_v4() {
        let policy = OctopusPolicy::default();
        let ctx = ctx_with_certs(&[]);
        let (fp, version) =
            generate_primary(ctx, "EDDSA", false, None).unwrap();
        assert_eq!(version, 4);
        // An ECDH subkey, as before.
        let (ecdh_fp, version) =
            generate_subkey(ctx, &fp, "ECDH", false, None).unwrap();
        assert_eq!(version, 4);

        // RFC 9980, Section 3.5: the other six only in v6 keys.
        // Refused on every backend, before the backend is asked.
        for name in ["ML-KEM-1024+X448", "ML-DSA-65+ED25519",
                     "ML-DSA-87+ED448", "SLH-DSA-SHAKE-128s",
                     "SLH-DSA-SHAKE-128f", "SLH-DSA-SHAKE-256s"]
        {
            assert_eq!(generate_subkey(ctx, &fp, name, false, None),
                       Err(RNP_ERROR_BAD_PARAMETERS.as_u32()), "{}", name);
        }
        // A subkey of a v4 key is a v4 key (RFC 9580, Section
        // 10.1.3), so it cannot be a v6 key.
        assert_eq!(generate_subkey(ctx, &fp, "ECDH", true, None),
                   Err(RNP_ERROR_BAD_PARAMETERS.as_u32()));

        let kem = PublicKeyAlgorithm::MLKEM768_X25519;
        if ! kem.is_supported() {
            assert_ne!(backend_has_rfc9980(), Some(true));
            assert_eq!(generate_subkey(ctx, &fp, "ML-KEM-768+X25519",
                                       false, None),
                       Err(RNP_ERROR_NOT_SUPPORTED.as_u32()));
            assert_eq!(cert(ctx, &fp).keys().count(), 2);
            rnp_try!(rnp_ffi_destroy(ctx));
            return;
        }

        assert_eq!(generate_subkey(ctx, &fp, "ML-KEM-768+X25519",
                                   true, None),
                   Err(RNP_ERROR_BAD_PARAMETERS.as_u32()));
        let (kem_fp, version) =
            generate_subkey(ctx, &fp, "ML-KEM-768+X25519", false, None)
            .unwrap();
        assert_eq!(version, 4);
        assert_eq!(kem_fp.as_bytes().len(), 20);
        let cert = cert(ctx, &fp);
        rnp_try!(rnp_ffi_destroy(ctx));

        // Nothing else was added: the direct key signature, the user
        // ID binding, and two subkey bindings.
        assert_eq!(cert.keys().count(), 3);
        assert_eq!(check_signatures(&cert), 4);
        let vc = cert.with_policy(&policy, None).unwrap();
        let mut encryption = vc.keys().for_transport_encryption()
            .map(|k| k.key().fingerprint()).collect::<Vec<_>>();
        encryption.sort();
        let mut expected = vec![ecdh_fp, kem_fp.clone()];
        expected.sort();
        assert_eq!(encryption, expected);
        let ka = vc.keys().subkeys()
            .find(|k| k.key().fingerprint() == kem_fp).unwrap();
        assert_eq!(ka.key().pk_algo(), kem);
        assert_eq!(ka.key().version(), 4);
        check_key_works(&ka.key().clone().parts_into_secret().unwrap()
                        .role_as_unspecified(), None);
    }

    /// What is refused, on every backend.
    #[test]
    fn rfc9980_generate_refused() {
        let ctx = ctx_with_certs(&[]);

        // Not signing-capable, so not a primary key (RFC 9580,
        // Section 10.1.5).
        for name in ["ML-KEM-768+X25519", "ML-KEM-1024+X448"] {
            assert_eq!(generate_primary(ctx, name, true, None),
                       Err(RNP_ERROR_BAD_PARAMETERS.as_u32()));
        }

        // Classic algorithms are generated as before, as v4 keys;
        // v6 is not implemented for them.
        for name in ["RSA", "ECDSA", "EDDSA"] {
            assert_eq!(generate_primary(ctx, name, true, None),
                       Err(RNP_ERROR_NOT_SUPPORTED.as_u32()));
        }

        // RNP: no size and no curve for the algorithms of RFC 9980.
        for (algo, name, _) in SIGNATURE_ALGORITHMS {
            let mut op: *mut RnpOpGenerate = null_mut();
            let r = unsafe {
                rnp_op_generate_create(&mut op, ctx, c(name).as_ptr())
            };
            if ! algo.is_supported() {
                assert_eq!(r, RNP_ERROR_NOT_SUPPORTED.as_u32());
                continue;
            }
            assert_eq!(r, OK);
            assert_eq!(unsafe { rnp_op_generate_set_bits(op, 4096) },
                       RNP_ERROR_BAD_PARAMETERS.as_u32());
            assert_eq!(unsafe {
                rnp_op_generate_set_curve(op, c("Ed25519").as_ptr())
            }, RNP_ERROR_BAD_PARAMETERS.as_u32());
            rnp_try!(rnp_op_generate_set_v6_key(op));
            rnp_try!(rnp_op_generate_destroy(op));
        }
        // But for the classic algorithms as before.
        let mut op: *mut RnpOpGenerate = null_mut();
        rnp_try!(rnp_op_generate_create(&mut op, ctx, c("ECDSA").as_ptr()));
        rnp_try!(rnp_op_generate_set_bits(op, 256));
        rnp_try!(rnp_op_generate_set_curve(op, c("NIST P-384").as_ptr()));
        rnp_try!(rnp_op_generate_destroy(op));

        assert_eq!(unsafe { rnp_op_generate_set_v6_key(null_mut()) },
                   RNP_ERROR_NULL_POINTER.as_u32());
        rnp_try!(rnp_ffi_destroy(ctx));

        // A primary key that violates the key version binding of
        // RFC 9980, Section 3.5 does not sign a subkey binding.  The
        // primary key here is not a key, so this works on every
        // backend, and it shows that we refuse before we look at the
        // key material.
        for algo in [PublicKeyAlgorithm::MLDSA65_Ed25519,
                     PublicKeyAlgorithm::SLHDSA128f]
        {
            let cert =
                key_version_binding::v4_primary_key_without_signature(algo)
                .unwrap();
            let ctx = ctx_with_certs(&[&cert]);
            for name in ["ECDH", "RSA", "ML-KEM-768+X25519"] {
                assert_eq!(generate_subkey(ctx, &cert.fingerprint(), name,
                                           false, None),
                           Err(RNP_ERROR_BAD_PARAMETERS.as_u32()),
                           "{} {}", algo, name);
            }
            rnp_try!(rnp_ffi_destroy(ctx));
        }
    }

    /// Classic keys are generated as before.
    #[test]
    fn generate_classic() {
        let policy = OctopusPolicy::default();
        let ctx = ctx_with_certs(&[]);
        for (primary, subkey) in [("EDDSA", "ECDH"), ("RSA", "RSA")] {
            let (fp, version) =
                generate_primary(ctx, primary, false, None).unwrap();
            assert_eq!(version, 4);
            let (_, version) =
                generate_subkey(ctx, &fp, subkey, false, None).unwrap();
            assert_eq!(version, 4);
            let cert = cert(ctx, &fp);
            let dk: Vec<_> = cert.primary_key().self_signatures().collect();
            assert_eq!(dk.len(), 1);
            // No AEAD ciphersuites: unchanged.
            assert_eq!(dk[0].preferred_aead_ciphersuites(), None);
            let vc = cert.with_policy(&policy, None).unwrap();
            assert_eq!(vc.keys().for_signing().count(), 1);
            assert_eq!(vc.keys().for_transport_encryption().count(), 1);
        }
        rnp_try!(rnp_ffi_destroy(ctx));
    }

    /// Generated keys with a password are protected like the keys
    /// that rnp_key_protect protects: v6 keys using AEAD with
    /// AES-256 and OCB, and the iterated and salted S2K (answer 11b);
    /// v4 keys as before, the ML-KEM-768+X25519 subkey of a v4 key
    /// too, like in RNP.
    #[test]
    fn generate_protection() {
        use crate::testdata::protection::{
            assert_protected_as_before,
            assert_v6_protection,
        };

        let password = "secret";
        let ctx = ctx_with_certs(&[]);
        let mut passwords = Passwords { password: Some(password), calls: 0 };
        rnp_try!(rnp_ffi_set_pass_provider(
            ctx, password_cb, &mut passwords as *mut _ as *mut c_void));

        // v4 keys, on every backend, and the v4 ML-KEM-768+X25519
        // subkey where the backend has the algorithm.
        let (fp, version) =
            generate_primary(ctx, "EDDSA", false, Some(password)).unwrap();
        assert_eq!(version, 4);
        generate_subkey(ctx, &fp, "ECDH", false, Some(password)).unwrap();
        let mlkem = PublicKeyAlgorithm::MLKEM768_X25519.is_supported();
        if mlkem {
            generate_subkey(ctx, &fp, "ML-KEM-768+X25519", false,
                            Some(password)).unwrap();
        }
        let v4 = cert(ctx, &fp);
        assert_eq!(v4.keys().secret().count(), if mlkem { 3 } else { 2 });
        for ka in v4.keys().secret() {
            assert_eq!(ka.key().version(), 4);
            assert_protected_as_before(ka.key());
            check_key_works(ka.key(), Some(password));
        }

        // v6 keys, where the backend has the algorithms.
        let algo = PublicKeyAlgorithm::MLDSA65_Ed25519;
        if can_sign_using(algo) {
            let (fp, version) = generate_primary(
                ctx, "ML-DSA-65+ED25519", true, Some(password)).unwrap();
            assert_eq!(version, 6);
            for kem in ["ML-KEM-768+X25519", "ML-KEM-1024+X448"] {
                generate_subkey(ctx, &fp, kem, true, Some(password)).unwrap();
            }
            let v6 = cert(ctx, &fp);
            assert_eq!(v6.keys().secret().count(), 3);
            for ka in v6.keys().secret() {
                assert_v6_protection(ka.key());
                check_key_works(ka.key(), Some(password));
            }
        } else {
            assert_ne!(backend_has_rfc9980(), Some(true));
        }
        if backend_has_rfc9980() == Some(true) {
            assert!(mlkem);
            assert!(can_sign_using(algo));
        }

        rnp_try!(rnp_ffi_destroy(ctx));
    }
}
