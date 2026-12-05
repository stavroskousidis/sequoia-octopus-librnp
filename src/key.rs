use std::{
    cmp::min,
    fmt,
    io,
    sync::{
        Arc,
        RwLock,
        RwLockReadGuard,
        RwLockWriteGuard,
    },
    time::{
        Duration,
        SystemTime,
        UNIX_EPOCH,
    },
};
use libc::{
    c_char,
    c_void,
    size_t,
};

use sequoia_openpgp as openpgp;
use openpgp::{
    cert::{
        Cert,
        CertRevocationBuilder,
        SubkeyRevocationBuilder,
        amalgamation::ValidAmalgamation,
        amalgamation::key::ValidErasedKeyAmalgamation,
    },
    packet::{
        Packet,
        Signature,
        UserID,
        Key,
        key::{
            PublicParts,
            UnspecifiedParts,
            UnspecifiedRole,
        },
        signature::SignatureBuilder,
    },
    policy::Policy,
    serialize::Serialize,
    types::{
        HashAlgorithm,
        PublicKeyAlgorithm,
        ReasonForRevocation,
        RevocationStatus,
        SignatureType,
    },
};

use crate::{
    RnpResult,
    RnpContext,
    RnpOutput,
    keygrip::keygrip_of,
    RnpSignature,
    RnpUserID,
    RnpPasswordFor,
    str_to_rnp_buffer,
    c_str_to_rnp_buffer,
    c_str_to_rnp_buffer_lossy,
    cstr_to_str,
    armor::CrLfWriter,
    flags::*,
    conversions::*,
    error::*,
    signature::ca_signatures,
    tbprofile::TBProfile,
};

pub struct RnpKey {
    pub(crate) ctx: *mut RnpContext,
    key: Key<UnspecifiedParts, UnspecifiedRole>,
    cert: Option<Arc<RwLock<Cert>>>,
}

impl fmt::Debug for RnpKey {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("RnpKey")
            .field("ctx", &self.ctx)
            .field("key", &self.key.fingerprint())
            .field("cert", {
                &if let Some(c) = self.cert.as_ref() {
                    if let Ok(c) = c.read() {
                        c.fingerprint().to_hex()
                    } else {
                        "[LOCKED]".into()
                    }
                } else {
                    "Unknown".into()
                }
            })
            .finish()
    }
}

impl RnpKey {
    /// Creates a new RnpKey without reference to the containing certificate.
    ///
    /// If at all possible you should use the `new` variant.  This is
    /// because when the certificate is needed and it is not
    /// available, it is looked up in the keystore.  This introduces
    /// two failure modes: the key is not present, there are multiple
    /// keys that have the same fingerprint.  In the latter case, we
    /// return the best match, which should usually be good enough.
    pub fn without_cert(ctx: *mut RnpContext,
                        key: Key<UnspecifiedParts, UnspecifiedRole>) -> Self {
        let mut key = RnpKey {
            ctx,
            key,
            cert: None,
        };
        key.find_cert();

        key
    }

    // SAFETY: ctx must not be NULL.
    pub unsafe fn new(ctx: *mut RnpContext,
               key: Key<UnspecifiedParts, UnspecifiedRole>,
               cert: &Cert) -> Self {
        rnp_function!(RnpKey::new, crate::TRACE);
        let ctx = unsafe { &mut *ctx };

        let cert_cell = if let Some(cert_cell)
            = ctx.certs.read().cert_cell_by_primary_fp(&cert.fingerprint())
        {
            Arc::clone(&cert_cell)
        } else {
            // We've been asked to create a key handle to a key that
            // is not in our keystore.  That's not good.  There are a
            // few things we can do:
            //
            //   1. Crash (this function is infallible).
            //   2. Supply None (this will cause problems later).
            //   3. Reference the passed certificate.
            //   4. Insert the passed certificate into the keystore.
            //
            // For now we opt for #3.  #4 might be better since we
            // don't treat the keyring as a curated keyring anyway.
            warn!("Attempt to create key handle for key ({}, {}) \
                   that is not in the keystore",
                  cert.fingerprint(), key.fingerprint());
            Arc::new(RwLock::new(cert.clone()))
        };

        RnpKey {
            ctx,
            key,
            cert: Some(cert_cell),
        }
    }

    fn find_cert(&mut self) {
        rnp_function!(RnpKey::find_cert, crate::TRACE);
        if self.cert.is_none() {
            // There may be multiple certificates with the same key.
            // Prefer an exact match (i.e., fingerprint *and* secret
            // key material match), if one is available.

            let ctx = unsafe { &*self.ctx };
            let fp = self.key.fingerprint();

            let mut candidates = Vec::new();
            for cell in ctx.certs.read().cert_cell_by_fp(&fp) {
                let cert = cell.read().unwrap();
                for k in cert.keys().key_handle(&fp) {
                    // Eq compares the secret parts when parts is
                    // unspecified.
                    candidates.push(
                        (if &self.key
                         == k.key()
                             .role_as_unspecified()
                             .parts_as_unspecified()
                         {
                             0
                         } else {
                             1
                         },
                         cert.fingerprint(),
                         Arc::clone(&cell)))
                }
            }

            if candidates.len() == 0 {
                warn!("No certificate in key store has the key {:X}", fp);
                return;
            }

            candidates.sort_by_key(|a| { (a.0, a.1.clone()) });
            self.cert = candidates.into_iter().next().map(|(exact, _, cell)| {
                if exact == 1 {
                    warn!("No certificate exactly contains the key {}", fp);
                }

                cell
            });
        }
    }

    fn cert(&mut self) -> Option<RwLockReadGuard<'_, Cert>> {
        self.find_cert();
        self.try_cert()
    }
    pub(crate) fn try_cert(&self) -> Option<RwLockReadGuard<'_, Cert>> {
        self.cert.as_ref().map(|c| c.read().unwrap())
    }

    fn cert_mut(&mut self) -> Option<RwLockWriteGuard<'_, Cert>> {
        self.find_cert();
        self.try_cert_mut()
    }
    fn try_cert_mut(&self) -> Option<RwLockWriteGuard<'_, Cert>> {
        let ctx = unsafe { &*self.ctx };
        ctx.certs.read().mark_updated();
        self.cert.as_ref().map(|c| c.write().unwrap())
    }

    /// Sets the key's run-time role from its certificate.
    ///
    /// If `cert` is given, it must be the key's certificate, and the
    /// handle's own reference is not used.  The key's role is needed
    /// to decrypt and encrypt secret key material that is protected
    /// using AEAD (see [`crate::protection::with_role`]); handles
    /// that were made with `role_into_unspecified` have lost it.  If
    /// the certificate is not known, the key is left as it is.
    pub(crate) fn restore_role(&mut self, cert: Option<&Cert>) {
        let fp = self.key.fingerprint();
        let primary = if let Some(cert) = cert {
            Some(cert.fingerprint() == fp)
        } else {
            self.try_cert().map(|cert| cert.fingerprint() == fp)
        };

        if let Some(primary) = primary {
            self.key = crate::protection::with_role(self.key.clone(), primary);
        }
    }
}

impl std::ops::Deref for RnpKey {
    type Target = Key<UnspecifiedParts, UnspecifiedRole>;

    fn deref(&self) -> &Self::Target {
        &self.key
    }
}

impl From<RnpKey> for Key<UnspecifiedParts, UnspecifiedRole> {
    fn from(k: RnpKey) -> Self {
        k.key
    }
}

#[no_mangle] pub unsafe extern "C"
fn rnp_locate_key(ctx: *mut RnpContext,
                  identifier_type: *const c_char,
                  identifier: *const c_char,
                  key: *mut *mut RnpKey)
                  -> RnpResult {
    rnp_function!(rnp_locate_key, crate::TRACE);

    let ctx = assert_ptr_mut!(ctx);
    let identifier_type = assert_str!(identifier_type);
    let identifier = assert_str!(identifier);
    let key = assert_ptr_mut!(key);

    let id = rnp_try!(
        rnp_try!(RnpIdentifierType::from_rnp_id(identifier_type))
            .with_identifier(identifier));
    t!("Locating key by {:?}", id);

    // Thunderbird is looking up an identifier.  Now is a good time to
    // check for WoT updates.  However, we cannot stall our caller,
    // hence we schedule a background job and wait for a little while.
    rnp_try_or!(
        (*ctx).certs.update_wot_in_background((*ctx).policy.clone()),
        Error::Generic.into());

    // (*ctx).cert also takes a read lock.  But we need to keep the
    // key store locked for when we look up the matching certificate's
    // cell.
    let ks = (&*ctx).certs.read();
    if let Some(cert) = (*ctx).cert(&id) {
        use RnpIdentifier::*;
        let k = match id {
            UserID(_) => cert.primary_key().key().clone()
                .role_into_unspecified(),
            KeyID(id) => cert.keys().key_handle(id)
                .nth(0).expect("must exist in cert").key().clone(),
            Fingerprint(fp) => cert.keys().key_handle(fp)
                .nth(0).expect("must exist in cert").key().clone(),
            Keygrip(grip) => cert.keys().filter(|k| {
                keygrip_of(k.key().mpis()).map(|g| g == grip).unwrap_or(false)
            })
                .nth(0).expect("must exist in cert").key().clone(),
        }.parts_into_unspecified();

        let cert = Some(ks.cert_cell_by_primary_fp(&cert.fingerprint())
                        .expect("just looked it up"));
        drop(ks);
        *key = Box::into_raw(Box::new(RnpKey {
            ctx,
            key: k,
            // XXX: (*ctx).cert() already found the cell.  If that
            // function returned the cell instead, then we could avoid
            // this lock and look up.
            cert,
        }));
    } else {
        *key = std::ptr::null_mut();
    }
    rnp_success!()
}

#[no_mangle] pub unsafe extern "C"
fn rnp_key_handle_destroy(key: *mut RnpKey)
                          -> RnpResult {
    rnp_function!(rnp_key_handle_destroy, crate::TRACE);
    arg!(key);

    if ! key.is_null() {
        drop(Box::from_raw(key));
    }
    rnp_success!()
}

#[no_mangle] pub unsafe extern "C"
fn rnp_key_get_keyid(key: *const RnpKey,
                     keyid: *mut *mut c_char)
                     -> RnpResult {
    rnp_function!(rnp_key_get_keyid, crate::TRACE);
    let key = assert_ptr_ref!(key);
    let keyid = assert_ptr_mut!(keyid);

    *keyid = str_to_rnp_buffer(format!("{:X}", (*key).keyid()));
    rnp_success!()
}

#[no_mangle] pub unsafe extern "C"
fn rnp_key_get_fprint(key: *const RnpKey,
                     fprint: *mut *mut c_char)
                     -> RnpResult {
    rnp_function!(rnp_key_get_fprint, crate::TRACE);
    let key = assert_ptr_ref!(key);
    let fprint = assert_ptr_mut!(fprint);

    *fprint = str_to_rnp_buffer(format!("{:X}", (*key).fingerprint()));
    rnp_success!()
}

#[no_mangle] pub unsafe extern "C"
fn rnp_key_get_alg(key: *const RnpKey,
                   alg: *mut *mut c_char)
                   -> RnpResult {
    rnp_function!(rnp_key_get_alg, crate::TRACE);
    let key = assert_ptr_ref!(key);
    let alg = assert_ptr_mut!(alg);

    *alg = str_to_rnp_buffer((*key).pk_algo().to_rnp_id());
    rnp_success!()
}

#[no_mangle] pub unsafe extern "C"
fn rnp_key_get_curve(key: *mut RnpKey, curve_out: *mut *mut c_char)
                     -> RnpResult {
    rnp_function!(rnp_key_get_curve, crate::TRACE);
    let key = assert_ptr_ref!(key);
    let curve_out = assert_ptr_mut!(curve_out);

    use openpgp::crypto::mpi::PublicKey;
    match key.key.mpis() {
        | PublicKey::EdDSA { curve, .. }
        | PublicKey::ECDSA { curve, .. }
        | PublicKey::ECDH { curve, .. } => {
            use openpgp::types::Curve::*;
            // We want to return an error on unknown curves.
            match curve {
                | NistP256
                | NistP384
                | NistP521
                | BrainpoolP256
                | BrainpoolP512
                | Ed25519
                | Cv25519 => (),
                _ => rnp_return_status!(RNP_ERROR_BAD_PARAMETERS),
            };

            *curve_out = str_to_rnp_buffer(curve.to_rnp_id());
            rnp_success!()
        },
        // Not an ECC algorithm.
        _ => rnp_return_status!(RNP_ERROR_BAD_PARAMETERS),
    }
}

impl RnpKey {
    fn is_primary(&mut self) -> Result<bool> {
        let key_fpr = self.fingerprint();
        if let Some(cert) = self.cert() {
            Ok(cert.fingerprint() == key_fpr)
        } else {
            Err(RNP_ERROR_NO_SUITABLE_KEY)
        }
    }
}

// XXX: A key can be both primary and subkey at the same time in
// different certs, and what this function returns is not clearly
// defined.  The result depends on the order the keys are returned.
#[no_mangle] pub unsafe extern "C"
fn rnp_key_is_primary(key: *mut RnpKey,
                      result: *mut bool)
                      -> RnpResult {
    rnp_function!(rnp_key_is_primary, crate::TRACE);
    let key = assert_ptr_mut!(key);
    let result = assert_ptr_mut!(result);
    *result = rnp_try!((*key).is_primary());
    rnp_success!()
}

// XXX: A key can be both primary and subkey at the same time in
// different certs, and what this function returns is not clearly
// defined.  The result depends on the order the keys are returned.
#[no_mangle] pub unsafe extern "C"
fn rnp_key_is_sub(key: *mut RnpKey,
                  result: *mut bool)
                  -> RnpResult {
    rnp_function!(rnp_key_is_sub, crate::TRACE);
    let key = assert_ptr_mut!(key);
    let result = assert_ptr_mut!(result);
    *result = ! rnp_try!((*key).is_primary());
    rnp_success!()
}

#[no_mangle] pub unsafe extern "C"
fn rnp_key_get_grip(key: *const RnpKey,
                    grip: *mut *mut c_char)
                   -> RnpResult {
    rnp_function!(rnp_key_get_grip, crate::TRACE);
    let key = assert_ptr_ref!(key);
    let grip = assert_ptr_mut!(grip);

    rnp_return_status!(if let Ok(keygrip) = keygrip_of((*key).mpis()) {
        *grip = str_to_rnp_buffer(keygrip.to_string());
        RNP_SUCCESS
    } else {
        RNP_ERROR_GENERIC
    })
}

#[no_mangle] pub unsafe extern "C"
fn rnp_key_get_primary_grip(key: *mut RnpKey,
                            grip: *mut *mut c_char)
                            -> RnpResult {
    rnp_function!(rnp_key_get_primary_grip, crate::TRACE);
    let key = assert_ptr_mut!(key);
    let grip = assert_ptr_mut!(grip);

    rnp_return_status!(if let Some(cert) = (*key).cert() {
        if let Ok(keygrip) = keygrip_of(cert.primary_key().key().mpis()) {
            *grip = str_to_rnp_buffer(keygrip.to_string());
            RNP_SUCCESS
        } else {
            RNP_ERROR_GENERIC
        }
    } else {
        RNP_ERROR_NO_SUITABLE_KEY
    })
}

/// XXX: This is a really odd function.  How can we not have the
/// public key?
#[no_mangle] pub unsafe extern "C"
fn rnp_key_have_public(key: *const RnpKey,
                       result: *mut bool)
                       -> RnpResult {
    rnp_function!(rnp_key_have_public, crate::TRACE);
    let _ = assert_ptr_ref!(key);
    let result = assert_ptr_mut!(result);

    *result = true;
    rnp_success!()
}

#[no_mangle] pub unsafe extern "C"
fn rnp_key_have_secret(key: *const RnpKey,
                       result: *mut bool)
                       -> RnpResult {
    rnp_function!(rnp_key_have_secret, crate::TRACE);
    let key = assert_ptr_ref!(key);
    let result = assert_ptr_mut!(result);

    let mut has_secret = (*key).has_secret();

    // If there is no secret in the Thunderbird keyring, we are
    // looking at the gpg-agent store.  However, we have to be careful
    // to only report secret keys after Thunderbird has created their
    // encrypted passphrase file, otherwise Thunderbird will complain
    // about the OpenPGP state being corrupted, and disable OpenPGP
    // support.
    if ! has_secret && TBProfile::has_encrypted_passphrase_txt() {
        has_secret = (*(*key).ctx).certs.key_on_agent(&(*key).key);
    }

    t!("returning {:?}", has_secret);
    *result = has_secret;
    rnp_success!()
}

#[no_mangle] pub unsafe extern "C"
fn rnp_key_get_bits(key: *const RnpKey,
                    bits: *mut u32)
                    -> RnpResult {
    rnp_function!(rnp_key_get_bits, crate::TRACE);
    let key = assert_ptr_ref!(key);
    let bits = assert_ptr_mut!(bits);

    rnp_return_status!(if let Some(b) = public_key_bits((*key).mpis()) {
        *bits = b as u32;
        RNP_SUCCESS
    } else {
        RNP_ERROR_NO_SUITABLE_KEY
    })
}

/// Returns the size of the public key in bits.
///
/// Sequoia does not define a size for the algorithms defined in RFC
/// 9980.  Like RNP, we return the size of the algorithm-specific part
/// of the public key, i.e. of the fixed-length octet strings in the
/// key packet.  Note that this is not a security level.
fn public_key_bits(mpis: &openpgp::crypto::mpi::PublicKey) -> Option<usize> {
    use openpgp::crypto::mpi::PublicKey::*;
    match mpis {
        MLDSA65_Ed25519 { eddsa, mldsa } =>
            Some((eddsa.len() + mldsa.len()) * 8),
        MLDSA87_Ed448 { eddsa, mldsa } =>
            Some((eddsa.len() + mldsa.len()) * 8),
        SLHDSA128s { public } => Some(public.len() * 8),
        SLHDSA128f { public } => Some(public.len() * 8),
        SLHDSA256s { public } => Some(public.len() * 8),
        MLKEM768_X25519 { ecdh, mlkem } =>
            Some((ecdh.len() + mlkem.len()) * 8),
        MLKEM1024_X448 { ecdh, mlkem } =>
            Some((ecdh.len() + mlkem.len()) * 8),
        _ => mpis.bits(),
    }
}

/// Returns the version of the key packet.
///
/// A subkey reports its own packet version.
#[no_mangle] pub unsafe extern "C"
fn rnp_key_get_version(key: *const RnpKey,
                       version: *mut u32)
                       -> RnpResult {
    rnp_function!(rnp_key_get_version, crate::TRACE);
    let key = assert_ptr_ref!(key);
    let version = assert_ptr_mut!(version);

    *version = (*key).version() as u32;
    rnp_success!()
}

#[no_mangle] pub unsafe extern "C"
fn rnp_key_get_creation(key: *const RnpKey,
                        creation: *mut u32)
                    -> RnpResult {
    rnp_function!(rnp_key_get_creation, crate::TRACE);
    let key = assert_ptr_ref!(key);
    let creation = assert_ptr_mut!(creation);

    *creation =
        (*key).creation_time().duration_since(UNIX_EPOCH)
        .expect("creation time is representable as epoch")
        .as_secs() as u32;
    rnp_success!()
}

#[no_mangle] pub unsafe extern "C"
fn rnp_key_get_expiration(key: *mut RnpKey,
                          expiration: *mut u32)
                          -> RnpResult {
    rnp_function!(rnp_key_get_expiration, crate::TRACE);
    let key = assert_ptr_mut!(key);
    let expiration = assert_ptr_mut!(expiration);
    let fp = key.fingerprint();
    let policy = (*(key.ctx)).policy().clone();

    if let Some(cert) = key.cert().as_ref()
        .and_then(|c| c.with_policy(&policy, None).ok())
    {
        if let Some(vka) = cert.keys().key_handle(fp.clone()).nth(0) {
            *expiration =
                vka.key_validity_period().map(|d| d.as_secs() as u32)
                .unwrap_or(0); // 0 is special and means does not expire.
        } else {
            // Not valid under the policy.  Treat as expired.
            t!("The (sub)key {} is not valid under the standard policy, \
                treating as expired.", &fp);

            // Expired immediately.  0 is special and means does not expire.
            *expiration = 1;
        }
    } else {
        // Not valid under the policy.  Treat as expired.
        t!("The (sub)key {} is not valid under the standard policy, \
            treating as expired.", fp);

        // Expired immediately.  0 is special and means does not expire.
        *expiration = 1;
    }
    if *expiration > 0 {
        t!("{} expires {} seconds after its creation",
           fp, *expiration);
    } else {
        t!("{} does not expire", fp);
    }
    rnp_success!()
}

#[no_mangle] pub unsafe extern "C"
fn rnp_key_get_primary_uid(key: *mut RnpKey,
                           uid: *mut *mut c_char)
                           -> RnpResult {
    rnp_function!(rnp_key_get_primary_uid, crate::TRACE);
    let key = assert_ptr_mut!(key);
    let uid = assert_ptr_mut!(uid);
    let policy = (*(key.ctx)).policy().clone();

    // If we fail to find a primary userid using the standard policy,
    // we fall back to using the relaxed policy.  This value is only
    // used for displaying purposes, and falling back seems reasonable
    // to me.
    rnp_return_status!(if let Some(cert) = (*key).cert().as_ref()
        .and_then(|c| c.with_policy(&policy, None).ok()
                  .or_else(|| c.with_policy(crate::policy::RELAXED, None)
                           .ok()))
    {
        if let Ok(u) = cert.primary_userid() {
            *uid = c_str_to_rnp_buffer_lossy(u.userid().value());
            RNP_SUCCESS
        } else {
            RNP_ERROR_GENERIC
        }
    } else {
        RNP_ERROR_NO_SUITABLE_KEY
    })
}

// XXX: should we only consider valid userids, or all of them?
#[no_mangle] pub unsafe extern "C"
fn rnp_key_get_uid_at(key: *mut RnpKey,
                      idx: size_t,
                      uid: *mut *mut c_char)
                      -> RnpResult {
    rnp_function!(rnp_key_get_uid_at, crate::TRACE);
    let key = assert_ptr_mut!(key);
    arg!(idx);
    let uid = assert_ptr_mut!(uid);

    rnp_return_status!(if let Some(cert) = (*key).cert() {
        if let Some(u) = cert.userids().nth(idx) {
            if let Some(ptr) = c_str_to_rnp_buffer(u.userid().value()) {
                *uid = ptr;
                RNP_SUCCESS
            } else {
                RNP_ERROR_GENERIC
            }
        } else {
            RNP_ERROR_BAD_PARAMETERS
        }
    } else {
        RNP_ERROR_NO_SUITABLE_KEY
    })
}

// XXX: should we only consider valid userids, or all of them?
#[no_mangle] pub unsafe extern "C"
fn rnp_key_get_uid_handle_at(key: *mut RnpKey,
                             idx: size_t,
                             uid: *mut *mut RnpUserID)
                             -> RnpResult {
    rnp_function!(rnp_key_get_uid_handle_at, crate::TRACE);
    let key = assert_ptr_mut!(key);
    let uid = assert_ptr_mut!(uid);

    let ctx = (*key).ctx;
    rnp_return_status!(if let Some(cert) = (*key).cert() {
        if let Some(u) = cert.userids().nth(idx) {
            if let Some(u) = RnpUserID::new(ctx,
                                            u.userid().clone(),
                                            cert.clone()) {
                *uid = Box::into_raw(Box::new(u));
                RNP_SUCCESS
            } else {
                RNP_ERROR_GENERIC
            }
        } else {
            RNP_ERROR_BAD_PARAMETERS
        }
    } else {
        RNP_ERROR_NO_SUITABLE_KEY
    })
}

// XXX: should we only consider valid userids, or all of them?
#[no_mangle] pub unsafe extern "C"
fn rnp_key_get_uid_count(key: *mut RnpKey,
                         count: *mut size_t)
                         -> RnpResult {
    rnp_function!(rnp_key_get_uid_count, crate::TRACE);
    let key = assert_ptr_mut!(key);
    let count = assert_ptr_mut!(count);

    rnp_return_status!(if let Some(cert) = (*key).cert() {
        *count = cert.userids().count();
        RNP_SUCCESS
    } else {
        RNP_ERROR_NO_SUITABLE_KEY
    })
}

// XXX: should we only consider valid subkeys, or all of them?
#[no_mangle] pub unsafe extern "C"
fn rnp_key_get_subkey_at(key: *mut RnpKey,
                         idx: size_t,
                         subkey: *mut *mut RnpKey)
                         -> RnpResult {
    rnp_function!(rnp_key_get_subkey_at, crate::TRACE);
    let key = assert_ptr_mut!(key);
    let subkey = assert_ptr_mut!(subkey);

    rnp_return_status!(if let Some(cell) = (*key).cert.as_ref() {
        let cert = cell.read().unwrap();

        if let Some(k) = cert.keys().subkeys().nth(idx) {
            *subkey = Box::into_raw(Box::new(RnpKey {
                ctx: (*key).ctx,
                key: k.key().clone()
                    .parts_into_unspecified()
                    .role_into_unspecified(),
                cert: Some(Arc::clone(cell)),
            }));
            RNP_SUCCESS
        } else {
            RNP_ERROR_BAD_PARAMETERS
        }
    } else {
        RNP_ERROR_NO_SUITABLE_KEY
    })
}

// XXX: should we only consider valid subkeys, or all of them?
#[no_mangle] pub unsafe extern "C"
fn rnp_key_get_subkey_count(key: *mut RnpKey,
                            count: *mut size_t)
                            -> RnpResult {
    rnp_function!(rnp_key_get_subkey_count, crate::TRACE);
    let key = assert_ptr_mut!(key);
    let count = assert_ptr_mut!(count);

    rnp_return_status!(if let Some(cert) = (*key).cert() {
        *count = cert.keys().subkeys().count();
        RNP_SUCCESS
    } else {
        RNP_ERROR_NO_SUITABLE_KEY
    })
}

#[no_mangle] pub unsafe extern "C"
fn rnp_key_get_signature_at(key: *mut RnpKey,
                            idx: size_t,
                            sig: *mut *mut RnpSignature)
                            -> RnpResult {
    rnp_function!(rnp_key_get_signature_at, crate::TRACE);
    let key = assert_ptr_mut!(key);
    arg!(idx);
    let sig = assert_ptr_mut!(sig);

    rnp_return_status!(if let Some(cert) = key.try_cert() {
        if let Some(subkey) = cert.keys().key_handle(key.fingerprint()).next() {
            if let Some((s, valid)) =
                ca_signatures(subkey.signatures()).nth(idx)
            {
                *sig = Box::into_raw(Box::new(
                    RnpSignature::new(key.ctx, s.clone(), valid)));
                RNP_SUCCESS
            } else {
                RNP_ERROR_BAD_PARAMETERS
            }
        } else {
            RNP_ERROR_NO_SUITABLE_KEY
        }
    } else {
        RNP_ERROR_NO_SUITABLE_KEY
    })
}

#[no_mangle] pub unsafe extern "C"
fn rnp_key_get_signature_count(key: *mut RnpKey,
                               count: *mut size_t)
                               -> RnpResult {
    rnp_function!(rnp_key_get_signature_count, crate::TRACE);
    let key = assert_ptr_mut!(key);
    let count = assert_ptr_mut!(count);

    rnp_return_status!(if let Some(cert) = key.try_cert() {
        if let Some(subkey) = cert.keys().key_handle(key.fingerprint()).next() {
            *count = ca_signatures(subkey.signatures()).count();
            RNP_SUCCESS
        } else {
            RNP_ERROR_NO_SUITABLE_KEY
        }
    } else {
        RNP_ERROR_NO_SUITABLE_KEY
    })
}

#[no_mangle] pub unsafe extern "C"
fn rnp_key_allows_usage(key: *mut RnpKey,
                        usage: *const c_char,
                        result: *mut bool)
                        -> RnpResult {
    rnp_function!(rnp_key_allows_usage, crate::TRACE);
    let key = assert_ptr_mut!(key);
    let usage = assert_str!(usage);
    let result = assert_ptr_mut!(result);
    let policy = (*((*key).ctx)).policy().clone();

    let usage = rnp_try!(RnpKeyUsage::from_rnp_id(usage));

    let fp = key.fingerprint();
    if let Some(cert) = (*key).cert().as_ref()
        .and_then(|c| c.with_policy(&policy, None).ok())
    {
        if let Some(vka) = cert
            .keys().key_handle(fp)
            .nth(0)
        {
            *result = vka.has_any_key_flag(usage.to_keyflags());
        } else {
            // Not valid under the policy.  Don't allow use of key.
            *result = false;
        }
    } else {
        // Not valid under the policy.  Don't allow use of key.
        *result = false;
    }
    rnp_success!()
}

// XXX: Revocation is a lot less binary than RNP would like it to be.
// How should we handle third-party revocations here?
#[no_mangle] pub unsafe extern "C"
fn rnp_key_is_revoked(key: *mut RnpKey,
                      result: *mut bool)
                      -> RnpResult {
    rnp_function!(rnp_key_is_revoked, crate::TRACE);
    let key = assert_ptr_mut!(key);
    let result = assert_ptr_mut!(result);
    let policy = (*((*key).ctx)).policy().clone();

    let fp = key.fingerprint();
    if let Some(cert) = (*key).cert().as_ref()
        .and_then(|c| c.with_policy(&policy, None).ok())
    {
        if let Some(vka) = cert
            .keys().key_handle(fp)
            .nth(0)
        {
            use openpgp::types::RevocationStatus::*;
            *result =
                match vka.revocation_status() {
                    Revoked(_) => true,
                    CouldBe(_) => false, // XXX
                    NotAsFarAsWeKnow => false,
                };
        } else {
            // Not valid under the policy.  Treat as revoked.
            *result = true;
        }
    } else {
        // Not valid under the policy.  Treat as revoked.
        *result = true;
    }
    rnp_success!()
}

/// Returns the signature that revokes the key, if any.
///
/// Stores NULL if there is no valid revocation signature.  Like
/// `rnp_key_is_revoked`, we rely on Sequoia to decide whether the
/// key is revoked: we only return revocation signatures that
/// Sequoia checked and that are acceptable under the policy, and we
/// ignore third-party revocations.  If there are several such
/// signatures, we return the first one that Sequoia reports.
///
/// Note: `rnp_key_is_revoked` also reports a key as revoked if it is
/// not valid under the policy.  In that case, there need not be a
/// revocation signature, and this function stores NULL.
#[no_mangle] pub unsafe extern "C"
fn rnp_key_get_revocation_signature(key: *mut RnpKey,
                                    sig: *mut *mut RnpSignature)
                                    -> RnpResult {
    rnp_function!(rnp_key_get_revocation_signature, crate::TRACE);
    let key = assert_ptr_mut!(key);
    let sig = assert_ptr_mut!(sig);
    let ctx = key.ctx;
    let policy = (*ctx).policy().clone();

    *sig = std::ptr::null_mut();

    let fp = key.fingerprint();
    let cert = if let Some(cert) = key.cert() {
        cert
    } else {
        rnp_return_status!(RNP_ERROR_BAD_PARAMETERS);
    };

    fn first(status: RevocationStatus) -> Option<openpgp::packet::Signature> {
        use openpgp::types::RevocationStatus::*;
        match status {
            Revoked(revs) => revs.into_iter().next().cloned(),
            CouldBe(_) => None, // XXX
            NotAsFarAsWeKnow => None,
        }
    }

    let rev = if cert.fingerprint() == fp {
        first(cert.revocation_status(&policy, None))
    } else if let Some(ka) = cert.keys().subkeys().key_handle(fp).next() {
        first(ka.revocation_status(&policy, None))
    } else {
        rnp_return_status!(RNP_ERROR_BAD_PARAMETERS);
    };

    if let Some(rev) = rev {
        *sig = Box::into_raw(Box::new(
            RnpSignature::new(ctx, rev, Some(true))));
    }
    rnp_success!()
}

#[no_mangle] pub unsafe extern "C"
fn rnp_key_export_autocrypt(key: *mut RnpKey,
                            subkey: *mut RnpKey,
                            uid: *const c_char,
                            output: *mut RnpOutput,
                            flags: u32)
                            -> RnpResult {
    rnp_function!(rnp_key_export_autocrypt, crate::TRACE);
    let key = assert_ptr_mut!(key);
    arg!(subkey);
    let uid = assert_str!(uid); // XXX: Could be NULL.
    let output = assert_ptr_mut!(output);
    arg!(flags);

    let policy = (*((*key).ctx)).policy().clone();

    fn f(policy: &dyn Policy, cert: RwLockReadGuard<Cert>, uid: &str,
         output: &mut dyn io::Write)
         -> openpgp::Result<()>
    {
        // Attempt to parse the given user id into only the email.
        let parsed_uid = UserID::from(uid.to_string());
        let addr = parsed_uid.email().ok().and_then(|e| e)
        // But fall back to whatever we got.
            .unwrap_or(uid);

        // Instead of implementing what RNP does, we use
        // sequoia-autocrypt for the normalization, and ignore subkey.
        use sequoia_autocrypt::AutocryptHeader;
        let header = AutocryptHeader::new_sender(policy, &cert, addr, None)?;
        let cert = header.key.expect("on success, the cleaned cert is there");
        cert.serialize(output)?;
        Ok(())
    }

    rnp_return_status!(if let Some(cert) = (*key).cert() {
        if let Err(e) = f(&policy, cert, uid, &mut *output) {
            log!("sequoia-octopus: failed to export for autocrypt: {}", e);
            RNP_ERROR_GENERIC
        } else {
            RNP_SUCCESS
        }
    } else {
        RNP_ERROR_NO_SUITABLE_KEY
    })
}

/// XXX: This API seems dangerous.
#[no_mangle] pub unsafe extern "C"
fn rnp_key_remove(key: *mut RnpKey,
                  flags: RnpKeyRemoveFlags)
                  -> RnpResult {
    rnp_function!(rnp_key_remove, crate::TRACE);
    let key = assert_ptr_mut!(key);
    arg!(flags);
    let ctx = &mut *key.ctx;

    let is_subkey = ! rnp_try!((*key).is_primary());
    let remove_public = flags & RNP_KEY_REMOVE_PUBLIC > 0;
    let remove_secret = flags & RNP_KEY_REMOVE_SECRET > 0;
    let remove_subkeys = flags & RNP_KEY_REMOVE_SUBKEYS > 0;

    match (is_subkey, remove_subkeys) {
        (false, false) => {
            // XXX RNP allows one to delete a primary key without
            // deleting the subkeys.  That is so odd.  We don't
            // support that, because:
            //
            //   - We store whole certificates, and without the
            //     primary key, we have no place to store the subkey.
            //   - The usecase for doing that seems dodgy.
            rnp_return_status!(RNP_ERROR_NOT_SUPPORTED);
        },
        (false, true) => (), // OK.
        (true, false) => (), // OK.
        (true, true) => rnp_return_status!(RNP_ERROR_BAD_PARAMETERS),
    }

    let fp = key.fingerprint();

    if remove_public {
        if ! ctx.certs.write().remove_all(&fp) {
            rnp_return_status!(RNP_ERROR_KEY_NOT_FOUND);
        }
    }
    else if remove_secret {
        if ! ctx.certs.write().remove_secret_key_material(&fp) {
            rnp_return_status!(RNP_ERROR_KEY_NOT_FOUND);
        }
    }

    rnp_success!()
}

#[no_mangle] pub unsafe extern "C"
fn rnp_key_export(key: *mut RnpKey,
                  output: *mut RnpOutput,
                  flags: RnpKeyExportFlags)
                  -> RnpResult {
    rnp_function!(rnp_key_export, crate::TRACE);
    let key = assert_ptr_mut!(key);
    let output = assert_ptr_mut!(output);
    arg!(flags);
    let key = &mut *key;

    let is_subkey = ! rnp_try!(key.is_primary());
    let armored = flags & RNP_KEY_EXPORT_ARMORED > 0;
    // XXX: This flag is so odd.  How can you not export the public
    // key?
    let _export_public = flags & RNP_KEY_EXPORT_PUBLIC > 0;
    let export_secret = flags & RNP_KEY_EXPORT_SECRET > 0;
    let export_subkeys = flags & RNP_KEY_EXPORT_SUBKEYS > 0;

    match (is_subkey, export_subkeys) {
        (false, false) => {
            // XXX RNP allows one to export a primary key without
            // exporting the subkeys.  That is so odd.
            () // Grudgingly...
        },
        (false, true) => (), // OK.
        (true, false) => (), // OK.
        (true, true) => rnp_return_status!(RNP_ERROR_BAD_PARAMETERS),
    }

    let mut cert = key.cert()
        .expect("worked for is_primary() above").clone();

    // Cut down cert.
    if ! export_subkeys {
        cert = cert.retain_subkeys(|_| false);
    } else if is_subkey {
        let subkey = key.fingerprint();
        cert = cert.retain_subkeys(|ska| ska.key().fingerprint() == subkey);
    }

    fn f(cert: Cert, armored: bool, export_secret: bool, sink: &mut RnpOutput)
         -> openpgp::Result<()> {
        match (armored, export_secret) {
            (false, false) => cert.export(sink)?,
            (false,  true) => cert.as_tsk().export(sink)?,
            // Like RNP, end the lines of the armor with CRLF.
            ( true, false) =>
                cert.armored().export(&mut CrLfWriter::new(sink))?,
            ( true,  true) =>
                cert.as_tsk().armored().export(&mut CrLfWriter::new(sink))?,
        }
        Ok(())
    }

    rnp_return_status!(if let Err(e) = f(cert, armored, export_secret, output) {
        warn!("failed to export key: {}", e);
        RNP_ERROR_WRITE
    } else {
        RNP_SUCCESS
    })
}

#[no_mangle] pub unsafe extern "C"
fn rnp_key_is_locked(key: *mut RnpKey,
                     result: *mut bool)
                     -> RnpResult {
    rnp_function!(rnp_key_is_locked, crate::TRACE);
    let key = assert_ptr_mut!(key);
    let result = assert_ptr_mut!(result);

    rnp_return_status!(if let Some(k) = key.key.parts_as_secret().ok() {
        *result = (*key.ctx).key_is_locked(k);
        RNP_SUCCESS
    } else {
        if thunderbird_workaround!() {
            // Tell Thunderbird that keys without secret key material
            // are unlocked.  This will make transparent encryption
            // using gpg-agent work.
            *result = false;
            RNP_SUCCESS
        } else {
            // Stock RNP will return an error if invoked on keys
            // without secret key material.
            RNP_ERROR_NO_SUITABLE_KEY
        }
    })
}

#[no_mangle] pub unsafe extern "C"
fn rnp_key_lock(key: *mut RnpKey)
                -> RnpResult {
    rnp_function!(rnp_key_lock, crate::TRACE);
    let key = assert_ptr_mut!(key);

    rnp_return_status!(if let Some(k) = key.key.parts_as_secret().ok() {
        (*key.ctx).key_lock(k);
        RNP_SUCCESS
    } else {
        RNP_ERROR_NO_SUITABLE_KEY
    })
}

#[no_mangle] pub unsafe extern "C"
fn rnp_key_unlock(key: *mut RnpKey,
                  password: *const c_char)
                  -> RnpResult {
    rnp_function!(rnp_key_unlock, crate::TRACE);
    let key = assert_ptr_mut!(key);

    let password = if password.is_null() {
        arg!(password);
        None
    } else {
        arg!("<REDACTED>");
        Some(rnp_try!(cstr_to_str(password)).to_string().into())
    };

    key.restore_role(None);
    rnp_return_status!(if let Some(k) = key.key.parts_as_secret().ok() {
        if let Err(e) = (*key.ctx).key_unlock(k.clone(), password) {
            warn!("rnp_key_unlock: {}", e);
            RNP_ERROR_GENERIC
        } else {
            RNP_SUCCESS
        }
    } else {
        RNP_ERROR_NO_SUITABLE_KEY
    })
}

#[no_mangle] pub unsafe extern "C"
fn rnp_key_is_protected(key: *mut RnpKey,
                        result: *mut bool)
                        -> RnpResult {
    rnp_function!(rnp_key_is_protected, crate::TRACE);
    let key = assert_ptr_mut!(key);
    let result = assert_ptr_mut!(result);
    *result = (key.has_secret() && ! key.has_unencrypted_secret())
        || (*key.ctx).certs.key_on_agent(&key.key);
    t!("Key {:X} is {}protected", key.fingerprint(),
       if *result { "" } else { "not " });
    rnp_success!()
}

#[no_mangle] pub unsafe extern "C"
fn rnp_key_get_protection_type(key: *mut RnpKey, typ: *mut *const c_char)
                        -> RnpResult {
    use openpgp::crypto::S2K;
    use openpgp::packet::key::SecretKeyMaterial;

    rnp_function!(rnp_key_get_protection_type, crate::TRACE);
    let key = assert_ptr_mut!(key);
    let typ = assert_ptr_mut!(typ);

    let r_typ = if (*(*key).ctx).certs.key_on_agent(&(*key).key) {
        // The secret key material is available, but we have no idea
        // how it is protected (it's unclear why this is even
        // relevant!).  But, if we don't return something that
        // suggests that the secret key material is available
        // *locally*, then Thunderbird will decide the key doesn't
        // really have secret key material (even if
        // rnp_key_have_secret returns true :/).  So, we just say that
        // the secret key material is unencrypted.
        "None"
    } else if let Ok(key) = key.parts_as_secret() {
        match key.secret() {
            SecretKeyMaterial::Unencrypted(_) => "None",
            SecretKeyMaterial::Encrypted(e) => {
                #[allow(deprecated)]
                match e.s2k() {
                    // Secret key material protected using AEAD (S2K
                    // usage octet 253, RFC 9580, Section 5.5.3),
                    // whatever the S2K, for example Argon2.  This is
                    // what the RNP that Thunderbird vendors as
                    // rnp_experimental reports.
                    s2k if e.aead_algo().is_some()
                        && ! matches!(s2k, S2K::Private { tag: 101, .. })
                        => "AEAD-encrypted",
                    S2K::Iterated { .. } => "Encrypted-Hashed",
                    S2K::Salted { .. } => "Encrypted",
                    S2K::Simple { .. } => "Encrypted",
                    S2K::Private { tag: 101, parameters } =>
                        if let Some(parameters) = parameters {
                            match parameters.get(0) {
                                Some(0) => // PGP_S2K_GPG_NONE
                                    "Unknown",
                                Some(1) => // PGP_S2K_GPG_NO_SECRET
                                    "GPG-None",
                                Some(2) => // PGP_S2K_GPG_SMARTCARD
                                    "GPG-Smartcard",
                                _ =>
                                    "Unknown",
                            }
                        } else {
                            "Unknown"
                        },
                    _ => "Unknown",
                }
            }
        }
    } else {
        "Unknown"
    };

    t!("returning {:?}", r_typ);
    *typ = str_to_rnp_buffer(r_typ);

    rnp_success!()
}

#[no_mangle] pub unsafe extern "C"
fn rnp_key_protect(rnp_key: *mut RnpKey,
                   password: *const c_char,
                   cipher: *const c_char,
                   cipher_mode: *const c_char,
                   hash: *const c_char,
                   iterations: size_t)
                   -> RnpResult {
    rnp_function!(rnp_key_protect, crate::TRACE);
    let rnp_key = assert_ptr_mut!(rnp_key);
    let password = assert_str!(confidential => password);
    arg!(cipher);
    arg!(cipher_mode);
    arg!(hash);
    arg!(iterations);
    let fp = rnp_key.fingerprint();

    rnp_key.restore_role(None);
    let ctx = &mut *rnp_key.ctx;
    let mut key =
        if let Ok(key) = rnp_key.key.clone().parts_into_secret() {
            key
        } else if ctx.certs.key_on_agent(&rnp_key.key) {
            // The secret key material is managed by the gpg-agent, we
            // cannot change the password, nor should we try to.  Just
            // turn this into a NOP.
            rnp_return_status!(RNP_SUCCESS);
        } else {
            rnp_return_status!(RNP_ERROR_NO_SUITABLE_KEY);
        };

    let f = || -> openpgp::Result<()> {
        if key.has_unencrypted_secret() {
            t!("Key {:X} is NOT currently protected", fp);
        } else {
            t!("Key {:X} is currently protected", fp);
            key = ctx.decrypt_key_for(None, key, RnpPasswordFor::Protect)
                .map_err(|_| Error::BadPassword)?;
        }

        let key = crate::protection::encrypt_secret(key, &password.into())?;

        // Update the copy of the key in this handle.
        rnp_key.key = key.clone().parts_into_unspecified();

        if let Some(mut cert) = rnp_key.cert_mut() {
            let key: openpgp::Packet =
                if key.fingerprint() == cert.fingerprint() {
                    key.role_into_primary().into()
                } else {
                    key.role_into_subordinate().into()
                };

            *cert = cert.clone().insert_packets(Some(key))?.0;
            Ok(())
        } else {
            Err(anyhow::anyhow!("Key for {:X} not found in keyring",
                                fp))
        }
    };

    rnp_return!(f())
}

#[no_mangle] pub unsafe extern "C"
fn rnp_key_unprotect(rnp_key: *mut RnpKey,
                     password: *const c_char)
                     -> RnpResult {
    rnp_function!(rnp_key_unprotect, crate::TRACE);
    let rnp_key = assert_ptr_mut!(rnp_key);
    let fp = rnp_key.fingerprint();
    let password = if password.is_null() {
        arg!(password);
        None
    } else {
        arg!("<REDACTED>");
        Some(rnp_try!(cstr_to_str(password)))
    };
    t!("password = {:?}",
       if password.is_some() { "Something" } else { "None" });

    rnp_key.restore_role(None);
    let ctx = &mut *rnp_key.ctx;
    let mut key =
        if let Ok(key) = rnp_key.key.clone().parts_into_secret() {
            key
        } else if ctx.certs.key_on_agent(&rnp_key.key) {
            // The secret key material is managed by the gpg-agent, we
            // cannot change the password, nor should we try to.  Just
            // turn this into a NOP.
            rnp_return_status!(RNP_SUCCESS);
        } else {
            rnp_return_status!(RNP_ERROR_NO_SUITABLE_KEY);
        };

    let f = || -> openpgp::Result<()> {
        if key.has_unencrypted_secret() {
            t!("Key {:X} is NOT currently protected, we're done", fp);
            return Ok(());
        } else {
            t!("Key {:X} is currently protected", fp);
            if let Some(p) = password {
                ctx.decrypt_secret_in_place(&mut key, &p.into())
                    .map_err(|_| Error::BadPassword)?;
            } else {
                key = ctx.decrypt_key_for(None, key, RnpPasswordFor::Protect)
                    .map_err(|_| Error::BadPassword)?;
            }
        }

        // Update the copy of the key in this handle.
        rnp_key.key = key.clone().parts_into_unspecified();

        if let Some(mut cert) = rnp_key.cert_mut() {
            let key: openpgp::Packet =
                if key.fingerprint() == cert.fingerprint() {
                    key.role_into_primary().into()
                } else {
                    key.role_into_subordinate().into()
                };

            *cert = cert.clone().insert_packets(Some(key))?.0;
            Ok(())
        } else {
            Err(anyhow::anyhow!("Key for {:X} not found in keyring",
                                fp))
        }
    };

    rnp_return!(f())
}


/// Checks that the primary key may make a revocation signature.
///
/// Sequoia does not ask the policy when it signs.  A v4 primary key
/// using one of the signature algorithms of RFC 9980 violates the key
/// version binding (RFC 9980, Section 3.5), and would make a v4
/// signature, which RFC 9980 forbids (Sections 5.3.1 and 6.2.1).
fn check_revoker(version: u8, pk_algo: PublicKeyAlgorithm)
                 -> openpgp::Result<()>
{
    crate::policy::check_key_version_binding(version, pk_algo, true)
}

/// Returns the hash algorithm to make a revocation signature with.
///
/// If the caller asked for a hash algorithm whose digest is too small
/// for one of the signature algorithms of RFC 9980 (Sections 5.3.1
/// and 6.2.1), we use SHA-256 instead, like RNP does.  If the caller
/// asked for none, Sequoia's default is used, which satisfies the
/// rule.
fn revocation_hash_algo(requested: Option<HashAlgorithm>,
                        pk_algo: PublicKeyAlgorithm)
                        -> Option<HashAlgorithm>
{
    requested.map(|h| crate::policy::signing_hash_algo(h, Some(pk_algo)))
}

#[no_mangle] pub unsafe extern "C"
fn rnp_key_export_revocation(key: *mut RnpKey,
                             output: *mut RnpOutput,
                             flags: u32,
                             hash: *const c_char,
                             code: *const c_char,
                             reason: *const c_char)
                             -> RnpResult {
    rnp_function!(rnp_key_export_revocation, crate::TRACE);
    let key = assert_ptr_mut!(key);
    let output = assert_ptr_mut!(output);
    arg!(flags);

    let hash = if hash.is_null() {
        arg!(hash);
        None
    } else {
        let hash = assert_str!(hash);
        Some(rnp_try!(HashAlgorithm::from_rnp_id(hash)))
    };

    let code = if code.is_null() {
        arg!(code);
        ReasonForRevocation::Unspecified
    } else {
        let code = assert_str!(code);
        rnp_try!(ReasonForRevocation::from_rnp_id(code))
    };

    let reason = if reason.is_null() {
        b""
    } else {
        assert_str!(reason).as_bytes()
    };

    if ! rnp_try!(key.is_primary()) {
        rnp_return_status!(RNP_ERROR_BAD_PARAMETERS);
    }

    if ! key.has_secret() {
        warn!("rnp_key_export_revocation: creating third-party revocation \
               not implemented");
        rnp_return_status!(RNP_ERROR_NOT_IMPLEMENTED);
    }

    if let Err(e) = check_revoker(key.key.version(), key.key.pk_algo()) {
        warn!("rnp_key_export_revocation: {}", e);
        rnp_return_status!(RNP_ERROR_NO_SUITABLE_KEY);
    }
    let hash = revocation_hash_algo(hash, key.key.pk_algo());

    fn f(key: &mut RnpKey, sink: &mut RnpOutput, hash: Option<HashAlgorithm>,
         code: ReasonForRevocation, reason: &[u8])
         -> openpgp::Result<()>
    {
        let ctx = unsafe { &mut *key.ctx };
        let primary_key = key.key.clone().parts_into_secret()?;
        let mut keypair =
            if let Some(cert) = key.cert().as_ref() {
                ctx.decrypt_key_for(Some(cert),
                                    primary_key,
                                    // XXX: This is what RNP
                                    // does, there is no
                                    // dedicated reason.
                                    RnpPasswordFor::Unlock)?
            } else {
                ctx.decrypt_key_for(None,
                                    primary_key,
                                    // XXX: This is what RNP
                                    // does, there is no
                                    // dedicated reason.
                                    RnpPasswordFor::Unlock)?
            }
            .into_keypair()?;

        let sig = CertRevocationBuilder::new()
            .set_reason_for_revocation(code, reason)?
            .build(&mut keypair, &*key.cert().expect("it is a primary"),
                   hash)?;

        // A v6 revocation certificate must include the primary key
        // (RFC 9580, Sections 10.1.2 and 10.1.3).  A v4 one is the
        // revocation signature alone, as RNP writes it.
        if key.key.version() == 6 {
            let primary = key.key.clone().parts_into_public()
                .role_into_primary();
            Packet::from(primary).serialize(sink)?;
        }
        Packet::from(sig).serialize(sink)?;
        Ok(())
    }

    rnp_return_status!(if let Err(e) = f(key, output, hash, code, reason) {
        warn!("rnp_key_export_revocation: {}", e);
        RNP_ERROR_GENERIC
    } else {
        RNP_SUCCESS
    })
}

#[no_mangle] pub unsafe extern "C"
fn rnp_key_revoke(key: *mut RnpKey,
                  flags: u32,
                  hash: *const c_char,
                  code: *const c_char,
                  reason: *const c_char)
                  -> RnpResult {
    rnp_function!(rnp_key_revoke, crate::TRACE);
    let key = assert_ptr_mut!(key);
    arg!(flags);
    let ctx = &mut *key.ctx;

    let hash = if hash.is_null() {
        arg!(hash);
        None
    } else {
        let hash = assert_str!(hash);
        Some(rnp_try!(HashAlgorithm::from_rnp_id(hash)))
    };

    let code = if code.is_null() {
        arg!(code);
        ReasonForRevocation::Unspecified
    } else {
        let code = assert_str!(code);
        rnp_try!(ReasonForRevocation::from_rnp_id(code))
    };

    let reason = if reason.is_null() {
        b""
    } else {
        assert_str!(reason).as_bytes()
    };

    let cert = if let Some(cert) = key.cert() {
        cert.clone()
    } else {
        rnp_return_status!(RNP_ERROR_NO_SUITABLE_KEY);
    };

    if ! cert.primary_key().key().has_secret() {
        warn!("rnp_key_export_revocation: creating third-party revocation \
               not implemented");
        rnp_return_status!(RNP_ERROR_NOT_IMPLEMENTED);
    }

    // The primary key makes the revocation, also for a subkey.
    let revoker = cert.primary_key().key();
    if let Err(e) = check_revoker(revoker.version(), revoker.pk_algo()) {
        warn!("rnp_key_revoke: {}", e);
        rnp_return_status!(RNP_ERROR_NO_SUITABLE_KEY);
    }
    let hash = revocation_hash_algo(hash, revoker.pk_algo());

    fn f(ctx: &mut RnpContext, cert: Cert, key: &mut RnpKey,
         hash: Option<HashAlgorithm>, code: ReasonForRevocation, reason: &[u8])
         -> openpgp::Result<()>
    {
        let is_primary = cert.fingerprint() == key.fingerprint();

        let primary_key =
            cert.primary_key().key().clone().parts_into_secret()?
            .role_into_unspecified();
        let mut keypair =
            if let Some(cert) = key.cert() {
                ctx.decrypt_key_for(Some(&*cert),
                                    primary_key,
                                    // XXX: This is what RNP
                                    // does, there is no
                                    // dedicated reason.
                                    RnpPasswordFor::Unlock)?
            } else {
                ctx.decrypt_key_for(None,
                                    primary_key,
                                    // XXX: This is what RNP
                                    // does, there is no
                                    // dedicated reason.
                                    RnpPasswordFor::Unlock)?
            }
            .into_keypair()?;

        let sig = if is_primary {
            CertRevocationBuilder::new()
                .set_reason_for_revocation(code, reason)?
                .build(&mut keypair, &cert, hash)?
        } else {
            SubkeyRevocationBuilder::new()
                .set_reason_for_revocation(code, reason)?
                .build(&mut keypair, &cert, key.key.role_as_subordinate(), hash)?
        };

        // Merge the revocation into the store.
        ctx.certs.write().insert(cert.insert_packets(Some(sig))?.0);
        Ok(())
    }

    rnp_return_status!(if let Err(e) = f(ctx, cert, key, hash, code, reason) {
        warn!("{}", e);
        RNP_ERROR_GENERIC
    } else {
        RNP_SUCCESS
    })
}

/// Returns how long to wait at `now` until a signature can be made
/// that is newer than one made at `superseded`.
///
/// The creation time of a signature has a resolution of one second.
/// Returns `None` if a signature made at `now` is newer than one made
/// at `superseded`.  Also returns `None` if `superseded` is ahead of
/// `now`, which means that the clock was set back: we never wait for
/// more than a second.
fn time_to_supersede(superseded: SystemTime, now: SystemTime)
                     -> Option<Duration>
{
    let second = Duration::new(1, 0);
    match superseded.checked_add(second)?.duration_since(now) {
        Ok(d) if d > Duration::new(0, 0) && d <= second => Some(d),
        _ => None,
    }
}

/// Makes sure that a signature made from now on is newer than the
/// given signatures, by waiting for the next second if necessary.
///
/// Sequoia uses the newest self signature, and if two have the same
/// creation time, which one it uses depends on the signatures'
/// values.  A new self signature must therefore be strictly newer
/// than the one it supersedes, or it takes effect only by chance.
fn wait_to_supersede<'a, I>(sigs: I)
    where I: Iterator<Item = &'a Signature>
{
    let superseded = if let Some(t) = sigs
        .filter_map(|sig| sig.signature_creation_time())
        .max()
    {
        t
    } else {
        return;
    };

    // The clock may be set while we wait, so look at it again
    // afterwards, but don't insist.
    for _ in 0..2 {
        if let Some(d) = time_to_supersede(superseded, SystemTime::now()) {
            std::thread::sleep(d);
        } else {
            break;
        }
    }
}

/// Makes the binding signature that changes the expiration of a
/// subkey that can sign, if Sequoia would make its primary key
/// binding signature with a hash algorithm that RFC 9980 forbids.
///
/// Sequoia's `set_expiration_time` makes the primary key binding
/// signature with the hash algorithm of the binding signature that it
/// supersedes.  If the subkey uses one of the signature algorithms of
/// RFC 9980, the primary key binding signature must use a hash
/// algorithm with a digest of at least 256 bits (Sections 5.3.1 and
/// 6.2.1), but a binding signature made by a primary key using
/// another algorithm need not.  Then this makes the signature like
/// Sequoia does, with SHA-256 for the primary key binding signature,
/// see [`crate::policy::signing_hash_algo`].  Otherwise, it returns
/// `None`, and Sequoia's function is to be used.
fn subkey_expiration_with_backsig_hash(
    vka: &ValidErasedKeyAmalgamation<'_, PublicParts>,
    primary_signer: &mut dyn openpgp::crypto::Signer,
    subkey_signer: &mut dyn openpgp::crypto::Signer,
    validity: Option<Duration>)
    -> openpgp::Result<Option<Vec<Signature>>>
{
    let binding = vka.binding_signature();
    let hash = crate::policy::signing_hash_algo(
        binding.hash_algo(), Some(vka.key().pk_algo()));
    if hash == binding.hash_algo() {
        return Ok(None);
    }

    let primary = vka.cert().primary_key().key();
    let subkey = vka.key().role_as_subordinate();
    let now = SystemTime::now();
    let backsig = SignatureBuilder::new(SignatureType::PrimaryKeyBinding)
        .set_signature_creation_time(now)?
        .set_hash_algo(hash)
        .sign_primary_key_binding(subkey_signer, primary, subkey)?;
    let sig = SignatureBuilder::from(binding.clone())
        .set_signature_creation_time(now)?
        .set_key_validity_period(validity)?
        .set_embedded_signature(backsig)?
        .sign_subkey_binding(primary_signer, primary, subkey)?;
    Ok(Some(vec![sig]))
}

#[no_mangle] pub unsafe extern "C"
fn rnp_key_set_expiration(key: *mut RnpKey,
                          expiry: u32)
                          -> RnpResult {
    rnp_function!(rnp_key_set_expiration, crate::TRACE);
    let key = assert_ptr_mut!(key);
    arg!(expiry);
    let ctx = &mut *key.ctx;

    let expiry = if expiry == 0 {
        None
    } else {
        Some(Duration::new(expiry as u64, 0))
    };

    let cert = if let Some(cert) = key.cert() {
        cert.clone()
    } else {
        rnp_return_status!(RNP_ERROR_NO_SUITABLE_KEY);
    };

    // The primary key makes the new signatures, also for a subkey.
    // If it violates the key version binding of RFC 9980 (Section
    // 3.5), they would be v4 signatures that RFC 9980 forbids
    // (Sections 5.3.1 and 6.2.1); a subkey that violates it is not
    // used.  Refuse before asking for a password.
    let primary = cert.primary_key().key();
    let violation = crate::policy::check_key_version_binding(
        primary.version(), primary.pk_algo(), true)
        .and_then(|()| if cert.fingerprint() == key.fingerprint() {
            Ok(())
        } else {
            crate::policy::check_key_version_binding(
                key.version(), key.pk_algo(), false)
        });
    if let Err(e) = violation {
        warn!("rnp_key_set_expiration: {}", e);
        rnp_return_status!(RNP_ERROR_NO_SUITABLE_KEY);
    }

    fn f(ctx: &mut RnpContext, cert: Cert, key: &RnpKey,
         expiry: Option<Duration>)
         -> openpgp::Result<()>
    {
        let is_primary = cert.fingerprint() == key.fingerprint();
        let absolute_expiration_time =
            expiry.map(|e| key.creation_time() + e);

        let mut primary_signer =
            match cert.primary_key().key().clone().role_into_unspecified()
            .parts_into_secret()
        {
            Ok(key) => {
                ctx.decrypt_key_for(Some(&cert),
                                    key,
                                    // XXX: This is what RNP
                                    // does, there is no
                                    // dedicated reason.
                                    RnpPasswordFor::Unlock)?
                    .into_keypair()?
            },
            Err(e) => {
                warn!("Cannot change expiration time without \
                        primary secret: {}", e);
                return Err(e);
            },
        };

        let policy = ctx.policy().clone();
        let vcert = cert.with_policy(&policy, None)?;
        let sigs = if is_primary {
            // The new signatures supersede the direct key signature
            // and the binding signatures of the user IDs that are not
            // revoked.
            let primary = vcert.primary_key();
            wait_to_supersede(
                primary.direct_key_signature().ok().into_iter()
                    .chain(vcert.userids().revoked(false)
                           .map(|ua| ua.binding_signature())));

            primary
                .set_expiration_time(
                    &mut primary_signer,
                    absolute_expiration_time)?
        } else {
            let vka = vcert.keys().key_handle(key.fingerprint()).nth(0)
                .ok_or(anyhow::anyhow!(
                    "subkey not bound, cannot change expiration time"))?;

            let mut subkey_signer =
                if vka.for_signing() || vka.for_authentication() {
                    match vka.key().clone().role_into_unspecified()
                        .parts_into_secret()
                    {
                        Ok(key) => {
                            Some(ctx.decrypt_key_for(Some(&cert),
                                                     key,
                                                     // XXX: This is what RNP
                                                     // does, there is no
                                                     // dedicated reason.
                                                     RnpPasswordFor::Unlock)?
                                 .into_keypair()?)
                        },
                        Err(e) => {
                            warn!("Cannot change expiration time without \
                                    subkey secret: {}", e);
                            return Err(e);
                        },
                    }
                } else {
                    None
                };

            // The new signature supersedes the subkey's binding
            // signature.
            wait_to_supersede(std::iter::once(vka.binding_signature()));

            let sigs = if let Some(subkey_signer) = subkey_signer.as_mut() {
                subkey_expiration_with_backsig_hash(
                    &vka, &mut primary_signer, subkey_signer, expiry)?
            } else {
                None
            };

            if let Some(sigs) = sigs {
                sigs
            } else {
                vka.set_expiration_time(
                    &mut primary_signer,
                    subkey_signer.as_mut()
                        .map(|pair| -> &mut dyn openpgp::crypto::Signer {
                            &mut *pair
                        }),
                    absolute_expiration_time)?
            }
        };

        // Merge the updated cert into the store.
        ctx.certs.write().insert(cert.insert_packets(sigs)?.0);
        Ok(())
    }

    rnp_return_status!(if let Err(e) = f(ctx, cert, key, expiry) {
        warn!("{}", e);
        RNP_ERROR_GENERIC
    } else {
        RNP_SUCCESS
    })
}

#[no_mangle] pub unsafe extern "C"
fn rnp_key_valid_till(key: *mut RnpKey,
                      result: *mut u32)
                      -> RnpResult {
    rnp_function!(rnp_key_valid_till, crate::TRACE);
    let result = assert_ptr_mut!(result);

    // The key expiration time is a 33-bit number, but the
    // RNP API only has place for a 32-bit number :/.
    let mut till = 0;
    let r = rnp_key_valid_till64(key, &mut till as *mut _);
    *result = min(u32::MAX as u64, till) as u32;
    r
}

#[no_mangle] pub unsafe extern "C"
fn rnp_key_valid_till64(key: *mut RnpKey,
                        result: *mut u64)
                        -> RnpResult {
    rnp_function!(rnp_key_valid_till64, crate::TRACE);
    let key = assert_ptr_mut!(key);
    let result = assert_ptr_mut!(result);

    // We need to clone it, because key.cert() takes a &mut.
    let k = key.key.clone().parts_into_public();
    let cert = if let Some(cert) = key.cert() {
        cert
    } else {
        t!("Could not find key's certificate.");
        rnp_return_status!(RNP_ERROR_BAD_PARAMETERS);
    };

    // According to the rnp_key_valid_till's documentation
    // (https://github.com/rnpgp/rnp/blob/7b636f1/include/rnp/rnp.h#L1518),
    // this function returns 0 if the key was never valid.  Otherwise,
    // it returns the minimum of the expiration and revocation time.
    //
    // Thunderbird only checks if the result is 0, and if so does not
    // show the key in the OpenPGP Key Manager.  So, if a key was
    // *ever* valid, then we should return a non-zero result.  This
    // means we want the relaxed policy (there is a cryptographically
    // valid signature that we may accept), not the Standard Policy,
    // which is stricter.
    let vc = if let Ok(vc) = cert.with_policy(crate::policy::RELAXED, None) {
        vc
    } else {
        // If it is not even valid with the relaxed policy, return 0.
        *result = 0;
        t!("cert not valid.");
        rnp_return_status!(RNP_SUCCESS);
    };

    // Make sure the key is valid.
    let ka = if let Some(ka) = vc.keys().filter(|ka| *ka.key() == k).nth(0) {
        ka
    } else {
        // If it is not even valid with the relaxed policy, return 0.
        *result = 0;
        t!("key not valid.");
        rnp_return_status!(RNP_SUCCESS);
    };

    // A key's expiration is the minimum of its expiration
    // and the primary key's expiration.

    let t_min = |a, b| {
        match (a, b) {
            (Some(p), Some(s)) => Some(min(p, s)),
            (None, Some(s)) => Some(s),
            (Some(p), None) => Some(p),
            (None, None) => None,
        }
    };

    // Recall: None means the key doesn't expire.
    let mut t = t_min(vc.primary_key().key_expiration_time(),
                      ka.key_expiration_time());

    if let RevocationStatus::CouldBe(revs) = vc.revocation_status() {
        t = revs.into_iter().fold(t, |t, rev| {
            t_min(t, rev.signature_creation_time())
        });
    };
    if let RevocationStatus::CouldBe(revs) = ka.revocation_status() {
        t = revs.into_iter().fold(t, |t, rev| {
            t_min(t, rev.signature_creation_time())
        });
    };

    if let Ok(unix) = t
        .unwrap_or(std::time::UNIX_EPOCH + Duration::new(u32::MAX as u64, 0))
        .duration_since(std::time::UNIX_EPOCH)
    {
        *result = unix.as_secs();
        t!("valid till: {}", *result);
    } else {
        // Ummm... this shouldn't happen, but if it does
        // conservatively consider the key to be invalid.
        *result = 0;
        t!("time failure.");
    }
    rnp_success!()
}

#[no_mangle] pub unsafe extern "C"
fn rnp_key_25519_bits_tweaked(key: *mut RnpKey, result_out: *mut bool)
                              -> RnpResult {
    rnp_function!(rnp_key_25519_bits_tweaked, crate::TRACE);
    let key = assert_ptr_mut!(key);
    let ctx = &mut *key.ctx;
    let result_out = assert_ptr_mut!(result_out);

    // First, check that we are a Curve25519 key.
    use openpgp::crypto::mpi::PublicKey;
    match key.key.mpis() {
        | PublicKey::ECDH { curve, .. } => {
            use openpgp::types::Curve::*;
            // We want to return an error on unknown curves.
            match curve {
                Cv25519 => (),
                _ => rnp_return_status!(RNP_ERROR_BAD_PARAMETERS),
            };
        },
        // Not an ECC algorithm.
        _ => rnp_return_status!(RNP_ERROR_BAD_PARAMETERS),
    }

    // RNP's implementation also considers unlocked keys.  Do the
    // same.
    let maybe_unlocked_key = ctx.key_unlocked_ref(&key.key)
        .map(|k| k.parts_as_unspecified())
        .unwrap_or(&key.key);

    // Now check the secret.
    use openpgp::packet::key;
    rnp_return_status!(match maybe_unlocked_key.optional_secret() {
        Some(key::SecretKeyMaterial::Unencrypted(k)) => k.map(|secret| {
            use openpgp::crypto::mpi::SecretKeyMaterial;
            match secret {
                SecretKeyMaterial::ECDH { scalar } => {
                    // OpenPGP stores the secret in reverse order.
                    const CURVE25519_SIZE: usize = 32;
                    const FIRST: usize = CURVE25519_SIZE - 1;
                    const LAST: usize = 0;

                    // Curve25519 Paper, Sec. 3: A user can, for
                    // example, generate 32 uniform random bytes,
                    // clear bits 0, 1, 2 of the first byte, clear bit
                    // 7 of the last byte, and set bit 6 of the last
                    // byte.
                    let scalar = scalar.value_padded(CURVE25519_SIZE);
                    *result_out =
                        scalar[FIRST] & !0b1111_1000 == 0
                        && scalar[LAST] & 0b1000_0000 == 0
                        && scalar[LAST] & 0b0100_0000 == 0b0100_0000;
                    RNP_SUCCESS

                },
                _ => RNP_ERROR_BAD_PARAMETERS,
            }
        }),
        _ => RNP_ERROR_BAD_PARAMETERS,
    })
}

#[no_mangle] pub unsafe extern "C"
fn rnp_key_25519_bits_tweak(key: *mut RnpKey)
                            -> RnpResult {
    rnp_function!(rnp_key_25519_bits_tweak, crate::TRACE);
    let key = assert_ptr_mut!(key);

    // First, check that we are a Curve25519 key.
    use openpgp::crypto::mpi::PublicKey;
    match key.key.mpis() {
        | PublicKey::ECDH { curve, .. } => {
            use openpgp::types::Curve::*;
            // We want to return an error on unknown curves.
            match curve {
                Cv25519 => (),
                _ => rnp_return_status!(RNP_ERROR_BAD_PARAMETERS),
            };
        },
        // Not an ECC algorithm.
        _ => rnp_return_status!(RNP_ERROR_BAD_PARAMETERS),
    }

    // Now check and clone the secret.
    const CURVE25519_SIZE: usize = 32;
    use openpgp::packet::key;
    use openpgp::crypto::mpi;
    let mut secret =
        match key.key.optional_secret() {
            Some(key::SecretKeyMaterial::Unencrypted(k)) =>
                rnp_try!(k.map(|secret| {
                    match secret {
                        mpi::SecretKeyMaterial::ECDH { scalar } =>
                            Ok(scalar.value_padded(CURVE25519_SIZE)),
                        _ => Err(RNP_ERROR_BAD_PARAMETERS),
                    }
                })),
            _ => rnp_return_status!(RNP_ERROR_BAD_PARAMETERS),
        };

    // OpenPGP stores the secret in reverse order.
    const FIRST: usize = CURVE25519_SIZE - 1;
    const LAST: usize = 0;

    // Curve25519 Paper, Sec. 3: A user can, for example, generate 32
    // uniform random bytes, clear bits 0, 1, 2 of the first byte,
    // clear bit 7 of the last byte, and set bit 6 of the last byte.
    secret[FIRST] &= 0b1111_1000;
    secret[LAST] &= !0b1000_0000;
    secret[LAST] |= 0b0100_0000;

    // Finally, replace the secret in the key.
    key.key = key.key.clone().add_secret(
        key::SecretKeyMaterial::Unencrypted(
            mpi::SecretKeyMaterial::ECDH { scalar: secret.into(), }
            .into()))
        .0.parts_into_unspecified();

    // And update the cert.
    let k = key.key.clone().parts_into_secret().unwrap();
    if let Some(mut cert) = key.cert_mut() {
        let key: openpgp::Packet =
            if k.fingerprint() == cert.fingerprint() {
                k.role_into_primary().into()
            } else {
                k.role_into_subordinate().into()
            };

        *cert = rnp_try_or!(cert.clone().insert_packets(Some(key)),
                            RNP_ERROR_GENERIC).0;
        rnp_success!()
    } else {
        warn!("Key for {:X} not found in keyring", k.fingerprint());
        rnp_return_status!(RNP_ERROR_GENERIC)
    }
}

/// Removes the given UID from KEY.
#[no_mangle] pub unsafe extern "C"
fn rnp_uid_remove(key: *mut RnpKey, uid: *mut RnpUserID)
                  -> RnpResult {
    rnp_function!(rnp_uid_remove, crate::TRACE);
    let key = assert_ptr_mut!(key);
    let uid = assert_ptr_ref!(uid);

    rnp_return_status!(if let Some(mut cert) = key.cert_mut() {
        *cert = cert.clone().retain_userids(|u| u.userid() != uid.userid());
        RNP_SUCCESS
    } else {
        RNP_ERROR_GENERIC
    })
}

type RnpKeySignaturesCB = fn(*mut RnpContext,
                             *mut c_void,
                             *mut RnpSignature,
                             *mut RnpKeyRemoveSignatureAction);

/// Removes signatures from KEY.
#[no_mangle] pub unsafe extern "C"
fn rnp_key_remove_signatures(key: *mut RnpKey,
                             flags: RnpKeyRemoveSignatureFlags,
                             pred: *mut RnpKeySignaturesCB,
                             cookie: *mut c_void)
                             -> RnpResult {
    rnp_function!(rnp_key_remove_signatures, crate::TRACE);
    let key = assert_ptr_mut!(key);
    arg!(flags);
    arg!(pred);
    arg!(cookie);

    let remove_invalid = flags & RNP_KEY_SIGNATURE_INVALID > 0;
    if remove_invalid {
        warn!("Flag RNP_KEY_SIGNATURE_INVALID not implemented, ignoring.");
    }
    let remove_unknown_key = flags & RNP_KEY_SIGNATURE_UNKNOWN_KEY > 0;
    if remove_unknown_key {
        warn!("Flag RNP_KEY_SIGNATURE_UNKNOWN_KEY not implemented, ignoring.");
    }
    let remove_non_selfsig = flags & RNP_KEY_SIGNATURE_NON_SELF_SIG > 0;

    if ! pred.is_null() {
        warn!("Predicate parameter not implemented, ignoring.");
    }

    if let Some(mut cert) = key.cert_mut() {
        let mut acc = Vec::new();

        // The primary key and related signatures.
        let pk_bundle = cert.primary_key().bundle();
        acc.push(pk_bundle.key().clone().into());
        for s in pk_bundle.self_signatures() { acc.push(s.clone().into()); }
        for s in pk_bundle.self_revocations()  { acc.push(s.clone().into()); }
        if ! remove_non_selfsig {
            for s in pk_bundle.other_revocations() { acc.push(s.clone().into()); }
            for s in pk_bundle.certifications() { acc.push(s.clone().into()); }
        }

        // The subkeys and related signatures.
        for skb in cert.keys().subkeys() {
            acc.push(skb.key().clone().into());
            for s in skb.self_signatures()   { acc.push(s.clone().into()); }
            for s in skb.self_revocations()  { acc.push(s.clone().into()); }
            if ! remove_non_selfsig {
                for s in skb.other_revocations() { acc.push(s.clone().into()); }
                for s in skb.certifications() { acc.push(s.clone().into()); }
            }
        }

        // The UserIDs.
        for uidb in cert.userids() {
            acc.push(uidb.userid().clone().into());
            for s in uidb.self_signatures()   { acc.push(s.clone().into()); }
            for s in uidb.self_revocations()  { acc.push(s.clone().into()); }
            for s in uidb.approvals()         { acc.push(s.clone().into()); }
            if ! remove_non_selfsig {
                for s in uidb.other_revocations() { acc.push(s.clone().into()); }
                for s in uidb.certifications() { acc.push(s.clone().into()); }
            }
        }

        // The UserAttributes.
        for uab in cert.user_attributes() {
            acc.push(uab.user_attribute().clone().into());
            for s in uab.self_signatures()   { acc.push(s.clone().into()); }
            for s in uab.self_revocations()  { acc.push(s.clone().into()); }
            for s in uab.approvals()         { acc.push(s.clone().into()); }
            if ! remove_non_selfsig {
                for s in uab.other_revocations() { acc.push(s.clone().into()); }
                for s in uab.certifications() { acc.push(s.clone().into()); }
            }
        }

        // The components that we do not understand, e.g. a secret
        // subkey using an algorithm that we do not know.  We must
        // not drop them just because signatures are removed.  Their
        // self-signatures cannot be verified, they are among the bad
        // signatures.
        for ub in cert.unknowns() {
            acc.push(ub.unknown().clone().into());
            if ! remove_non_selfsig {
                for s in ub.other_revocations() { acc.push(s.clone().into()); }
                for s in ub.certifications() { acc.push(s.clone().into()); }
            }
        }

        if ! remove_invalid {
            for s in cert.bad_signatures() { acc.push(s.clone().into()); }
        }

        *cert = rnp_try_or!(Cert::from_packets(acc.into_iter()),
                            RNP_ERROR_GENERIC);
        rnp_success!()
    } else {
        rnp_return_status!(RNP_ERROR_GENERIC)
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use libc::c_char;
    use std::ffi::CString;

    use sequoia_openpgp::serialize::SerializeInto;

    use crate::rnp_ffi_create;
    use crate::io::RnpInput;
    use crate::import::rnp_import_keys;
    use crate::rnp_output_to_memory;
    use crate::rnp_output_memory_get_buf;
    use crate::rnp_input_from_memory;
    use crate::rnp_input_destroy;
    use crate::rnp_output_destroy;
    use crate::rnp_ffi_destroy;

    const RNP_SUCCESS: u32 = crate::error::RNP_SUCCESS.as_u32();

    #[test]
    fn key_consistency() -> openpgp::Result<()> {
        // Consider the following scenario:
        //
        //  1. Look up a key using rnp_locate_key and get back an
        //     RnpKey handle.
        //
        //  2. Modify the underlying certificate without using the key
        //     handle returned in (1).
        //
        //  3. Use the key handle returned in (1) to access the
        //     certificate.
        //
        // Does (3) see the modifications made in (2) or not?  It
        // should see them.
        //
        // To check for this, create a certificate with a password,
        // and (1) get a reference to the primary key.  We then (2)
        // change the password of the certificate's key, and then (3)
        // export it.  We then check if the password was actually
        // modified.  If not, then the key handle did not see the
        // changes done in (2).
        let change_pw = |ctx: *mut RnpContext,
                         cert: &Cert, old: Option<&str>, new: Option<&str>|
            -> openpgp::Result<()>
        {
            let old_c = old.map(|s| {
                CString::new(s.as_bytes()).unwrap().into_raw() as *const c_char
            });
            let new_c = new.map(|s| {
                CString::new(s.as_bytes()).unwrap().into_raw() as *const c_char
            });

            let mut primary = None;
            for (i, k) in cert.keys().enumerate() {
                let mut key: *mut RnpKey = std::ptr::null_mut();
                let r = unsafe {
                    rnp_locate_key(ctx,
                                   b"fingerprint\x00".as_ptr() as *const c_char,
                                   CString::new(k.key().fingerprint().to_string())
                                   .unwrap().into_raw() as *const c_char,
                                   &mut key as *mut *mut _)
                };
                assert_eq!(r, RNP_SUCCESS);

                if let Some(old_c) = old_c {
                    let r = unsafe { rnp_key_unprotect(key, old_c) };
                    if r != RNP_SUCCESS {
                        return Err(anyhow::anyhow!("Failed to change password"));
                    }
                    log!("After unprotecting {} with {}",
                         k.key().fingerprint(), old.unwrap());
                    crate::cert_dump(
                        &unsafe { &mut *ctx }
                            .certs.read()
                            .by_primary_fp(&cert.fingerprint()).unwrap());
                }

                if let Some(new_c) = new_c {
                    let r = unsafe {
                        rnp_key_protect(key, new_c,
                                        std::ptr::null(),
                                        std::ptr::null(),
                                        std::ptr::null(),
                                        0)
                    };
                    assert_eq!(r, RNP_SUCCESS);
                    log!("After protecting {} with {}",
                         k.key().fingerprint(), new.unwrap());
                    crate::cert_dump(
                        &unsafe { &mut *ctx }
                            .certs.read()
                            .by_primary_fp(&cert.fingerprint()).unwrap());
                }

                if i == 0 {
                    primary = Some(key);
                } else {
                    let r = unsafe { rnp_key_handle_destroy(key) };
                    assert_eq!(r, RNP_SUCCESS);
                }
            }

            let primary = primary.unwrap();

            // Export the key use the primary key handle.
            let mut output: *mut RnpOutput = std::ptr::null_mut();
            let r = unsafe {
                rnp_output_to_memory(&mut output as *mut *mut _, 0)
            };
            assert_eq!(r, RNP_SUCCESS);

            let r = unsafe {
                rnp_key_export(primary, output,
                               RNP_KEY_EXPORT_ARMORED
                               | RNP_KEY_EXPORT_PUBLIC
                               | RNP_KEY_EXPORT_SECRET
                               | RNP_KEY_EXPORT_SUBKEYS)
            };
            assert_eq!(r, RNP_SUCCESS);

            let mut buf: *mut u8 = std::ptr::null_mut();
            let mut len: libc::size_t = 0;
            let r = unsafe {
                rnp_output_memory_get_buf(
                    output,
                    &mut buf as *mut *mut _,
                    &mut len as *mut _,
                    false)
            };
            assert_eq!(r, RNP_SUCCESS);

            let mut input: *mut RnpInput = std::ptr::null_mut();
            let r = unsafe {
                rnp_input_from_memory(
                    &mut input as *mut *mut _,
                    buf, len, false)
            };
            assert_eq!(r, RNP_SUCCESS);

            // And reload load.
            let r = unsafe {
                rnp_import_keys(
                    ctx, input,
                    RNP_LOAD_SAVE_PUBLIC_KEYS
                        | RNP_LOAD_SAVE_SECRET_KEYS,
                    std::ptr::null_mut() as *mut *mut _)
            };
            assert_eq!(r, RNP_SUCCESS);

            let r = unsafe {
                rnp_input_destroy(input)
            };
            assert_eq!(r, RNP_SUCCESS);

            let r = unsafe {
                rnp_output_destroy(output)
            };
            assert_eq!(r, RNP_SUCCESS);

            let r = unsafe { rnp_key_handle_destroy(primary) };
            assert_eq!(r, RNP_SUCCESS);

            Ok(())
        };

        let mut ctx: *mut RnpContext = std::ptr::null_mut();
        let r = unsafe {
            rnp_ffi_create(
                &mut ctx as *mut *mut _,
                b"GPG\x00".as_ptr() as *const c_char,
                b"GPG\x00".as_ptr() as *const c_char)
        };
        assert_eq!(r, RNP_SUCCESS);

        // Create a key.
        let (alice, _) = openpgp::cert::CertBuilder::new()
            .add_userid("alice")
            .add_signing_subkey()
            .set_password(Some("passw0rd".into()))
            .generate()?;

        // Import it into the context.
        let mut buffer = Vec::new();
        alice.as_tsk().serialize(&mut buffer)?;

        let mut input: *mut RnpInput = std::ptr::null_mut();
        let r = unsafe {
            rnp_input_from_memory(
                &mut input as *mut *mut _,
                buffer.as_ptr(), buffer.len(), false)
        };
        assert_eq!(r, RNP_SUCCESS);

        // And load the certificate.
        let r = unsafe {
            rnp_import_keys(
                ctx, input,
                RNP_LOAD_SAVE_PUBLIC_KEYS
                    | RNP_LOAD_SAVE_SECRET_KEYS,
                std::ptr::null_mut() as *mut *mut _)
        };
        assert_eq!(r, RNP_SUCCESS);

        let r = unsafe {
            rnp_input_destroy(input)
        };
        assert_eq!(r, RNP_SUCCESS);

        log!("ctx: keystore: {:?}", unsafe { &mut *ctx }.certs);

        change_pw(ctx, &alice, Some("passw0rd"), Some("new-password-1234"))
            .expect("success");

        change_pw(ctx, &alice, Some("new-password-1234"), Some("third-password"))
            .expect("correct password");

        // Make sure we can still change the password.
        assert!(change_pw(ctx, &alice, Some("bad-password"), Some("more-password"))
                .is_err());

        let r = unsafe {
            rnp_ffi_destroy(ctx)
        };
        assert_eq!(r, RNP_SUCCESS);

        Ok(())
    }

    #[test]
    fn curve25519_secret_tweaking() {
        fn test(buffer: &[u8]) {
            let mut ctx: *mut RnpContext = std::ptr::null_mut();
            let r = unsafe {
                rnp_ffi_create(
                    &mut ctx as *mut *mut _,
                    b"GPG\x00".as_ptr() as *const c_char,
                    b"GPG\x00".as_ptr() as *const c_char)
            };
            assert_eq!(r, RNP_SUCCESS);

            let mut input: *mut RnpInput = std::ptr::null_mut();
            let r = unsafe {
                rnp_input_from_memory(
                    &mut input as *mut *mut _,
                    buffer.as_ptr(), buffer.len(), false)
            };
            assert_eq!(r, RNP_SUCCESS);

            // And load the certificate.
            let r = unsafe {
                rnp_import_keys(
                    ctx, input,
                    RNP_LOAD_SAVE_PUBLIC_KEYS
                        | RNP_LOAD_SAVE_SECRET_KEYS,
                    std::ptr::null_mut() as *mut *mut _)
            };
            assert_eq!(r, RNP_SUCCESS);

            let r = unsafe {
                rnp_input_destroy(input)
            };
            assert_eq!(r, RNP_SUCCESS);

            log!("ctx: keystore: {:?}", unsafe { &mut *ctx }.certs);

            let mut key: *mut RnpKey = std::ptr::null_mut();
            let r = unsafe {
                rnp_locate_key(
                    ctx,
                    b"fingerprint\x00".as_ptr()
                        as *const c_char,
                    b"EA02B24FFD4C1B96616D3DF24766F6B9D5F21EB6\x00".as_ptr()
                        as *const c_char,
                    &mut key as *mut *mut _)
            };
            assert_eq!(r, RNP_SUCCESS);

            let mut result = false;
            let r = unsafe {
                rnp_key_25519_bits_tweaked(key, &mut result)
            };
            assert_eq!(r, RNP_SUCCESS);
            assert_eq!(result, false);

            let r = unsafe {
                rnp_key_25519_bits_tweak(key)
            };
            assert_eq!(r, RNP_SUCCESS);

            // Check modification against reference.
            let reference = b"-----BEGIN PGP PRIVATE KEY BLOCK-----
Comment: EB85 BB5F A33A 75E1 5E94  4E63 F231 550C 4F47 E38E
Comment: Alice Lovelace <alice@openpgp.example>

xVgEXEcE6RYJKwYBBAHaRw8BAQdArjWwk3FAqyiFbFBKT4TzXcVBqPTB3gmzlC/U
b7O1u10AAP9XBeW6lzGOLx7zHH9AsUDUTb2pggYGMzd0P3ulJ2AfvQ4RzSZBbGlj
ZSBMb3ZlbGFjZSA8YWxpY2VAb3BlbnBncC5leGFtcGxlPsKQBBMWCAA4AhsDBQsJ
CAcCBhUKCQgLAgQWAgMBAh4BAheAFiEE64W7X6M6deFelE5j8jFVDE9H444FAl2l
nzoACgkQ8jFVDE9H447pKwD6A5xwUqIDprBzrHfahrImaYEZzncqb25vkLV2arYf
a78A/R3AwtLQvjxwLDuzk4dUtUwvUYibL2sAHwj2kGaHnfICx10EXEcE6RIKKwYB
BAGXVQEFAQEHQEL/BiGtq0k84Km1wqQw2DIikVYrQrMttN8d7BPfnr4iAwEIBwAA
/3/xFPG6U17rhTuq+07gmEvaFYKfxRB6sgAYiW6TMTpQEK7CeAQYFggAIBYhBOuF
u1+jOnXhXpROY/IxVQxPR+OOBQJcRwTpAhsMAAoJEPIxVQxPR+OOWdABAMUdSzpM
hzGs1O0RkWNQWbUzQ8nUOeD9wNbjE3zR+yfRAQDbYqvtWQKN4AQLTxVJN5X5AWyb
Pnn+We1aTBhaGa86AQ==
=3GfK
-----END PGP PRIVATE KEY BLOCK-----
";
            use openpgp::parse::Parse;
            let reference_cert =
                openpgp::Cert::from_bytes(reference).unwrap();
            unsafe {
                use std::ops::Deref;
                assert_eq!(
                    (*key).cert.as_ref().unwrap().as_ref()
                    .read().unwrap().deref(),
                    &reference_cert);
            }

            let mut result = false;
            let r = unsafe {
                rnp_key_25519_bits_tweaked(key, &mut result)
            };
            assert_eq!(r, RNP_SUCCESS);
            assert_eq!(result, true);

            let r = unsafe {
                rnp_key_handle_destroy(key)
            };
            assert_eq!(r, RNP_SUCCESS);

            let r = unsafe {
                rnp_ffi_destroy(ctx)
            };
            assert_eq!(r, RNP_SUCCESS);
        }

        // Secret with LSB set.
        test(b"-----BEGIN PGP PRIVATE KEY BLOCK-----

xVgEXEcE6RYJKwYBBAHaRw8BAQdArjWwk3FAqyiFbFBKT4TzXcVBqPTB3gmzlC/U
b7O1u10AAP9XBeW6lzGOLx7zHH9AsUDUTb2pggYGMzd0P3ulJ2AfvQ4RzSZBbGlj
ZSBMb3ZlbGFjZSA8YWxpY2VAb3BlbnBncC5leGFtcGxlPsKQBBMWCAA4AhsDBQsJ
CAcCBhUKCQgLAgQWAgMBAh4BAheAFiEE64W7X6M6deFelE5j8jFVDE9H444FAl2l
nzoACgkQ8jFVDE9H447pKwD6A5xwUqIDprBzrHfahrImaYEZzncqb25vkLV2arYf
a78A/R3AwtLQvjxwLDuzk4dUtUwvUYibL2sAHwj2kGaHnfICx10EXEcE6RIKKwYB
BAGXVQEFAQEHQEL/BiGtq0k84Km1wqQw2DIikVYrQrMttN8d7BPfnr4iAwEIBwAA
/3/xFPG6U17rhTuq+07gmEvaFYKfxRB6sgAYiW6TMTpREK/CeAQYFggAIBYhBOuF
u1+jOnXhXpROY/IxVQxPR+OOBQJcRwTpAhsMAAoJEPIxVQxPR+OOWdABAMUdSzpM
hzGs1O0RkWNQWbUzQ8nUOeD9wNbjE3zR+yfRAQDbYqvtWQKN4AQLTxVJN5X5AWyb
Pnn+We1aTBhaGa86AQ==
=iQ01
-----END PGP PRIVATE KEY BLOCK-----
");
        // Secret with MSB set.
        test(b"-----BEGIN PGP PRIVATE KEY BLOCK-----

xVgEXEcE6RYJKwYBBAHaRw8BAQdArjWwk3FAqyiFbFBKT4TzXcVBqPTB3gmzlC/U
b7O1u10AAP9XBeW6lzGOLx7zHH9AsUDUTb2pggYGMzd0P3ulJ2AfvQ4RzSZBbGlj
ZSBMb3ZlbGFjZSA8YWxpY2VAb3BlbnBncC5leGFtcGxlPsKQBBMWCAA4AhsDBQsJ
CAcCBhUKCQgLAgQWAgMBAh4BAheAFiEE64W7X6M6deFelE5j8jFVDE9H444FAl2l
nzoACgkQ8jFVDE9H447pKwD6A5xwUqIDprBzrHfahrImaYEZzncqb25vkLV2arYf
a78A/R3AwtLQvjxwLDuzk4dUtUwvUYibL2sAHwj2kGaHnfICx10EXEcE6RIKKwYB
BAGXVQEFAQEHQEL/BiGtq0k84Km1wqQw2DIikVYrQrMttN8d7BPfnr4iAwEIBwAB
AP/xFPG6U17rhTuq+07gmEvaFYKfxRB6sgAYiW6TMTpQEDDCeAQYFggAIBYhBOuF
u1+jOnXhXpROY/IxVQxPR+OOBQJcRwTpAhsMAAoJEPIxVQxPR+OOWdABAMUdSzpM
hzGs1O0RkWNQWbUzQ8nUOeD9wNbjE3zR+yfRAQDbYqvtWQKN4AQLTxVJN5X5AWyb
Pnn+We1aTBhaGa86AQ==
=YOA6
-----END PGP PRIVATE KEY BLOCK-----
");

        // Secret with 2^254 bit cleared.
        test(b"-----BEGIN PGP PRIVATE KEY BLOCK-----

xVgEXEcE6RYJKwYBBAHaRw8BAQdArjWwk3FAqyiFbFBKT4TzXcVBqPTB3gmzlC/U
b7O1u10AAP9XBeW6lzGOLx7zHH9AsUDUTb2pggYGMzd0P3ulJ2AfvQ4RzSZBbGlj
ZSBMb3ZlbGFjZSA8YWxpY2VAb3BlbnBncC5leGFtcGxlPsKQBBMWCAA4AhsDBQsJ
CAcCBhUKCQgLAgQWAgMBAh4BAheAFiEE64W7X6M6deFelE5j8jFVDE9H444FAl2l
nzoACgkQ8jFVDE9H447pKwD6A5xwUqIDprBzrHfahrImaYEZzncqb25vkLV2arYf
a78A/R3AwtLQvjxwLDuzk4dUtUwvUYibL2sAHwj2kGaHnfICx10EXEcE6RIKKwYB
BAGXVQEFAQEHQEL/BiGtq0k84Km1wqQw2DIikVYrQrMttN8d7BPfnr4iAwEIBwAA
/j/xFPG6U17rhTuq+07gmEvaFYKfxRB6sgAYiW6TMTpQEG3CeAQYFggAIBYhBOuF
u1+jOnXhXpROY/IxVQxPR+OOBQJcRwTpAhsMAAoJEPIxVQxPR+OOWdABAMUdSzpM
hzGs1O0RkWNQWbUzQ8nUOeD9wNbjE3zR+yfRAQDbYqvtWQKN4AQLTxVJN5X5AWyb
Pnn+We1aTBhaGa86AQ==
=Txnk
-----END PGP PRIVATE KEY BLOCK-----
");
    }

    #[test]
    fn find_cert() -> anyhow::Result<()> {
        // Create a key.
        let (alice, _) = openpgp::cert::CertBuilder::new()
            .add_userid("alice")
            .add_signing_subkey()
            .generate()?;

        // Import it into the context.
        let buffer = alice.to_vec()?;

        for strip_secrets in [false, true] {
            eprintln!("stripping secrets {:?}", strip_secrets);

            let mut ctx: *mut RnpContext = std::ptr::null_mut();
            let r = unsafe {
                rnp_ffi_create(
                    &mut ctx as *mut *mut _,
                    b"GPG\x00".as_ptr() as *const c_char,
                    b"GPG\x00".as_ptr() as *const c_char)
            };
            assert_eq!(r, RNP_SUCCESS);

            let mut input: *mut RnpInput = std::ptr::null_mut();
            let r = unsafe {
                rnp_input_from_memory(
                    &mut input as *mut *mut _,
                    buffer.as_ptr(), buffer.len(), false)
            };
            assert_eq!(r, RNP_SUCCESS);

            // And load the certificate.
            let r = unsafe {
                rnp_import_keys(
                    ctx, input,
                    RNP_LOAD_SAVE_PUBLIC_KEYS
                        | RNP_LOAD_SAVE_SECRET_KEYS,
                    std::ptr::null_mut() as *mut *mut _)
            };
            assert_eq!(r, RNP_SUCCESS);

            let r = unsafe {
                rnp_input_destroy(input)
            };
            assert_eq!(r, RNP_SUCCESS);

            log!("ctx: keystore: {:?}", unsafe { &mut *ctx }.certs);

            for (i, key) in alice.keys().enumerate() {
                eprintln!("{}. {}...", i, key.key().fingerprint());
                let key = key.key().clone();
                let key = if strip_secrets {
                    key.take_secret().0
                        .parts_into_unspecified().role_into_unspecified()
                } else {
                    key.parts_into_unspecified().role_into_unspecified()
                };

                let rnp_key = RnpKey::without_cert(ctx, key);
                assert_eq!(rnp_key.cert.unwrap().read().unwrap().fingerprint(),
                           alice.fingerprint());
            }

            let r = unsafe {
                rnp_ffi_destroy(ctx)
            };
            assert_eq!(r, RNP_SUCCESS);
        }

        Ok(())
    }

    const RNP_ERROR_NULL_POINTER: u32 =
        crate::error::RNP_ERROR_NULL_POINTER.as_u32();

    /// Creates a context and imports the certificates.
    fn ctx_with_certs(certs: &[&Cert]) -> *mut RnpContext {
        let mut ctx: *mut RnpContext = std::ptr::null_mut();
        let r = unsafe {
            rnp_ffi_create(
                &mut ctx as *mut *mut _,
                b"GPG\x00".as_ptr() as *const c_char,
                b"GPG\x00".as_ptr() as *const c_char)
        };
        assert_eq!(r, RNP_SUCCESS);

        for cert in certs {
            let buffer = cert.to_vec().unwrap();
            let mut input: *mut RnpInput = std::ptr::null_mut();
            let r = unsafe {
                rnp_input_from_memory(
                    &mut input as *mut *mut _,
                    buffer.as_ptr(), buffer.len(), false)
            };
            assert_eq!(r, RNP_SUCCESS);

            let r = unsafe {
                rnp_import_keys(
                    ctx, input,
                    RNP_LOAD_SAVE_PUBLIC_KEYS,
                    std::ptr::null_mut() as *mut *mut _)
            };
            assert_eq!(r, RNP_SUCCESS);

            let r = unsafe { rnp_input_destroy(input) };
            assert_eq!(r, RNP_SUCCESS);
        }

        ctx
    }

    /// Looks up the key by its fingerprint.
    fn locate(ctx: *mut RnpContext, fp: &openpgp::Fingerprint)
              -> *mut RnpKey
    {
        let fp = CString::new(fp.to_hex()).unwrap();
        let mut key: *mut RnpKey = std::ptr::null_mut();
        let r = unsafe {
            rnp_locate_key(ctx,
                           b"fingerprint\x00".as_ptr() as *const c_char,
                           fp.as_ptr(),
                           &mut key as *mut *mut _)
        };
        assert_eq!(r, RNP_SUCCESS);
        assert!(! key.is_null());
        key
    }

    /// Returns the key's revocation signature, which may be NULL.
    fn revocation_signature(key: *mut RnpKey) -> *mut RnpSignature {
        // Initialize it with something that is not NULL so that we
        // notice that the function stores NULL.
        let mut sig = std::ptr::NonNull::<RnpSignature>::dangling().as_ptr();
        let r = unsafe {
            rnp_key_get_revocation_signature(key, &mut sig as *mut *mut _)
        };
        assert_eq!(r, RNP_SUCCESS);
        sig
    }

    /// Returns whether the key is revoked according to
    /// rnp_key_is_revoked.
    fn is_revoked(key: *mut RnpKey) -> bool {
        let mut revoked = false;
        let r = unsafe { rnp_key_is_revoked(key, &mut revoked as *mut _) };
        assert_eq!(r, RNP_SUCCESS);
        revoked
    }

    /// Returns the code and the text of the signature's reason for
    /// revocation.
    fn get_revocation_reason(sig: *mut RnpSignature) -> (String, Vec<u8>) {
        use std::ffi::CStr;
        use crate::signature::rnp_signature_get_revocation_reason;

        let mut code: *mut c_char = std::ptr::null_mut();
        let mut reason: *mut c_char = std::ptr::null_mut();
        let r = unsafe {
            rnp_signature_get_revocation_reason(
                sig, &mut code as *mut *mut _, &mut reason as *mut *mut _)
        };
        assert_eq!(r, RNP_SUCCESS);
        assert!(! code.is_null());
        assert!(! reason.is_null());
        let result = unsafe {
            (CStr::from_ptr(code).to_str().unwrap().to_string(),
             CStr::from_ptr(reason).to_bytes().to_vec())
        };
        unsafe {
            crate::buffer::rnp_buffer_destroy(code as *mut _);
            crate::buffer::rnp_buffer_destroy(reason as *mut _);
        }
        result
    }

    #[test]
    fn key_version() -> openpgp::Result<()> {
        use openpgp::Profile;
        use openpgp::cert::CertBuilder;

        let (v4, _) = CertBuilder::general_purpose(Some("v4"))
            .set_profile(Profile::RFC4880)?
            .generate()?;
        let (v6, _) = CertBuilder::general_purpose(Some("v6"))
            .set_profile(Profile::RFC9580)?
            .generate()?;

        // Make sure that we test what we mean to test.
        assert!(v4.keys().count() > 1);
        assert!(v6.keys().count() > 1);
        assert_eq!(v4.fingerprint().as_bytes().len(), 20);
        assert_eq!(v6.fingerprint().as_bytes().len(), 32);

        let ctx = ctx_with_certs(&[&v4, &v6]);

        // The primary key and the subkeys report their own version.
        for (cert, expected) in [(&v4, 4), (&v6, 6)] {
            for ka in cert.keys() {
                let key = locate(ctx, &ka.key().fingerprint());

                let mut version: u32 = 0;
                let r = unsafe {
                    rnp_key_get_version(key, &mut version as *mut _)
                };
                assert_eq!(r, RNP_SUCCESS);
                assert_eq!(version, expected);

                let r = unsafe { rnp_key_handle_destroy(key) };
                assert_eq!(r, RNP_SUCCESS);
            }
        }

        // NULL pointers.
        let key = locate(ctx, &v4.fingerprint());
        let mut version: u32 = 0;
        let r = unsafe {
            rnp_key_get_version(std::ptr::null(), &mut version as *mut _)
        };
        assert_eq!(r, RNP_ERROR_NULL_POINTER);
        let r = unsafe {
            rnp_key_get_version(key, std::ptr::null_mut())
        };
        assert_eq!(r, RNP_ERROR_NULL_POINTER);
        let r = unsafe { rnp_key_handle_destroy(key) };
        assert_eq!(r, RNP_SUCCESS);

        let r = unsafe { rnp_ffi_destroy(ctx) };
        assert_eq!(r, RNP_SUCCESS);
        Ok(())
    }

    #[test]
    fn revocation_signature_none() -> openpgp::Result<()> {
        use openpgp::cert::CertBuilder;

        let (cert, _) = CertBuilder::general_purpose(Some("alice"))
            .generate()?;
        let ctx = ctx_with_certs(&[&cert]);

        // Neither the primary key nor the subkeys are revoked.
        assert!(cert.keys().count() > 1);
        for ka in cert.keys() {
            let key = locate(ctx, &ka.key().fingerprint());
            assert!(! is_revoked(key));
            assert!(revocation_signature(key).is_null());
            let r = unsafe { rnp_key_handle_destroy(key) };
            assert_eq!(r, RNP_SUCCESS);
        }

        // NULL pointers.
        let key = locate(ctx, &cert.fingerprint());
        let mut sig: *mut RnpSignature = std::ptr::null_mut();
        let r = unsafe {
            rnp_key_get_revocation_signature(std::ptr::null_mut(),
                                             &mut sig as *mut *mut _)
        };
        assert_eq!(r, RNP_ERROR_NULL_POINTER);
        let r = unsafe {
            rnp_key_get_revocation_signature(key, std::ptr::null_mut())
        };
        assert_eq!(r, RNP_ERROR_NULL_POINTER);
        let r = unsafe { rnp_key_handle_destroy(key) };
        assert_eq!(r, RNP_SUCCESS);

        let r = unsafe { rnp_ffi_destroy(ctx) };
        assert_eq!(r, RNP_SUCCESS);
        Ok(())
    }

    #[test]
    fn revocation_signature_primary() -> openpgp::Result<()> {
        use openpgp::cert::CertBuilder;
        use openpgp::packet::signature::SignatureBuilder;
        use crate::signature::{
            rnp_signature_handle_destroy,
            rnp_signature_is_valid,
        };

        // The key is created, then revoked because it was
        // compromised, and then the user ID is signed again.  A
        // newer self-signature does not undo a hard revocation.
        let day = Duration::new(24 * 60 * 60, 0);
        let t0 = std::time::SystemTime::now() - 3 * day;

        let (cert, _) = CertBuilder::general_purpose(Some("alice"))
            .set_creation_time(t0)
            .generate()?;
        let mut signer = cert.primary_key().key().clone()
            .parts_into_secret()?.into_keypair()?;

        let rev = CertRevocationBuilder::new()
            .set_signature_creation_time(t0 + day)?
            .set_reason_for_revocation(ReasonForRevocation::KeyCompromised,
                                       b"It was the maid :/")?
            .build(&mut signer, &cert, None)?;

        let uid = cert.userids().next().unwrap();
        let binding = uid.userid().bind(
            &mut signer, &cert,
            SignatureBuilder::from(
                uid.self_signatures().next().unwrap().clone())
                .set_signature_creation_time(t0 + 2 * day)?)?;

        let (cert, _) = cert.insert_packets(vec![
            Packet::from(rev.clone()),
            Packet::from(binding),
        ])?;
        assert_eq!(cert.userids().next().unwrap().self_signatures().count(),
                   2);

        let ctx = ctx_with_certs(&[&cert]);

        // The primary key is revoked.
        let key = locate(ctx, &cert.fingerprint());
        assert!(is_revoked(key));
        let sig = revocation_signature(key);
        assert!(! sig.is_null());
        assert_eq!(unsafe { &(*sig) }.mpis(), rev.mpis());
        assert_eq!(get_revocation_reason(sig),
                   ("compromised".to_string(),
                    b"It was the maid :/".to_vec()));
        let r = unsafe { rnp_signature_is_valid(sig, 0) };
        assert_eq!(r, RNP_SUCCESS);
        let r = unsafe { rnp_signature_handle_destroy(sig) };
        assert_eq!(r, RNP_SUCCESS);
        let r = unsafe { rnp_key_handle_destroy(key) };
        assert_eq!(r, RNP_SUCCESS);

        // The subkeys have no revocation signature of their own.
        assert!(cert.keys().subkeys().count() > 0);
        for ka in cert.keys().subkeys() {
            let key = locate(ctx, &ka.key().fingerprint());
            assert!(! is_revoked(key));
            assert!(revocation_signature(key).is_null());
            let r = unsafe { rnp_key_handle_destroy(key) };
            assert_eq!(r, RNP_SUCCESS);
        }

        let r = unsafe { rnp_ffi_destroy(ctx) };
        assert_eq!(r, RNP_SUCCESS);
        Ok(())
    }

    #[test]
    fn revocation_signature_subkey() -> openpgp::Result<()> {
        use openpgp::cert::CertBuilder;
        use crate::signature::rnp_signature_handle_destroy;

        let (cert, _) = CertBuilder::general_purpose(Some("alice"))
            .generate()?;
        let mut signer = cert.primary_key().key().clone()
            .parts_into_secret()?.into_keypair()?;

        assert!(cert.keys().subkeys().count() > 1);
        let revoked = cert.keys().subkeys().next().unwrap().key().clone();
        let rev = SubkeyRevocationBuilder::new()
            .set_reason_for_revocation(ReasonForRevocation::KeyRetired,
                                       b"Not needed any more")?
            .build(&mut signer, &cert, &revoked, None)?;
        let (cert, _) = cert.insert_packets(rev.clone())?;

        let ctx = ctx_with_certs(&[&cert]);

        // Only that subkey is revoked.
        for ka in cert.keys() {
            let key = locate(ctx, &ka.key().fingerprint());
            let sig = revocation_signature(key);
            if ka.key().fingerprint() == revoked.fingerprint() {
                assert!(is_revoked(key));
                assert!(! sig.is_null());
                assert_eq!(unsafe { &(*sig) }.mpis(), rev.mpis());
                assert_eq!(get_revocation_reason(sig),
                           ("retired".to_string(),
                            b"Not needed any more".to_vec()));
                let r = unsafe { rnp_signature_handle_destroy(sig) };
                assert_eq!(r, RNP_SUCCESS);
            } else {
                assert!(! is_revoked(key));
                assert!(sig.is_null());
            }
            let r = unsafe { rnp_key_handle_destroy(key) };
            assert_eq!(r, RNP_SUCCESS);
        }

        let r = unsafe { rnp_ffi_destroy(ctx) };
        assert_eq!(r, RNP_SUCCESS);
        Ok(())
    }

    #[test]
    fn revocation_signature_third_party() -> openpgp::Result<()> {
        use openpgp::cert::CertBuilder;

        // Mallory makes a signature that claims to revoke Alice's
        // key.  We cannot tell whether that is a valid revocation,
        // so there is no revocation signature to return.
        let (alice, _) = CertBuilder::general_purpose(Some("alice"))
            .generate()?;
        let (mallory, _) = CertBuilder::general_purpose(Some("mallory"))
            .generate()?;
        let mut signer = mallory.primary_key().key().clone()
            .parts_into_secret()?.into_keypair()?;

        let rev = CertRevocationBuilder::new()
            .set_reason_for_revocation(ReasonForRevocation::KeyCompromised,
                                       b"Says Mallory")?
            .build(&mut signer, &alice, None)?;
        let (alice, _) = alice.insert_packets(rev)?;

        // Make sure that the signature is part of the certificate.
        assert_eq!(alice.primary_key().other_revocations().count(), 1);
        assert_eq!(alice.primary_key().self_revocations().count(), 0);

        let ctx = ctx_with_certs(&[&alice, &mallory]);

        // ... and that we kept it when we imported the certificate.
        assert_eq!(unsafe { &*ctx }.certs.read()
                   .by_primary_fp(&alice.fingerprint()).unwrap()
                   .primary_key().other_revocations().count(),
                   1);

        let key = locate(ctx, &alice.fingerprint());
        assert!(! is_revoked(key));
        assert!(revocation_signature(key).is_null());
        let r = unsafe { rnp_key_handle_destroy(key) };
        assert_eq!(r, RNP_SUCCESS);

        let r = unsafe { rnp_ffi_destroy(ctx) };
        assert_eq!(r, RNP_SUCCESS);
        Ok(())
    }

    #[test]
    fn revocation_reason_code_and_text() -> openpgp::Result<()> {
        use openpgp::cert::CertBuilder;
        use openpgp::packet::signature::SignatureBuilder;
        use openpgp::types::SignatureType;
        use crate::signature::{
            rnp_signature_get_revocation_reason,
            rnp_signature_handle_destroy,
        };

        // The codes are those of RFC 9580, Section 5.2.3.31, the
        // names are those of RNP.
        let reasons: &[(ReasonForRevocation, u8, &str, &[u8])] = &[
            (ReasonForRevocation::Unspecified, 0, "no", b""),
            (ReasonForRevocation::KeySuperseded, 1, "superseded",
             b"See my new key"),
            (ReasonForRevocation::KeyCompromised, 2, "compromised",
             b"It was the maid :/"),
            (ReasonForRevocation::KeyRetired, 3, "retired",
             "Tsch\u{fc}ss".as_bytes()),
            (ReasonForRevocation::UIDRetired, 32, "no longer valid",
             b"Left the company"),
            // RNP has no name for other codes.
            (ReasonForRevocation::Private(100), 100, "", b"Private use"),
            (ReasonForRevocation::Unknown(4), 4, "", b"Unknown code"),
        ];

        for (reason, code, name, text) in reasons {
            assert_eq!(u8::from(*reason), *code);

            let (cert, _) = CertBuilder::general_purpose(Some("alice"))
                .generate()?;
            let mut signer = cert.primary_key().key().clone()
                .parts_into_secret()?.into_keypair()?;
            let rev = CertRevocationBuilder::new()
                .set_reason_for_revocation(*reason, text)?
                .build(&mut signer, &cert, None)?;
            let (cert, _) = cert.insert_packets(rev)?;

            let ctx = ctx_with_certs(&[&cert]);
            let key = locate(ctx, &cert.fingerprint());
            let sig = revocation_signature(key);
            assert!(! sig.is_null(), "code {}", code);
            assert_eq!(get_revocation_reason(sig),
                       (name.to_string(), text.to_vec()),
                       "code {}", code);

            let r = unsafe { rnp_signature_handle_destroy(sig) };
            assert_eq!(r, RNP_SUCCESS);
            let r = unsafe { rnp_key_handle_destroy(key) };
            assert_eq!(r, RNP_SUCCESS);
            let r = unsafe { rnp_ffi_destroy(ctx) };
            assert_eq!(r, RNP_SUCCESS);
        }

        // A revocation without a Reason for Revocation subpacket,
        // and a reason that contains a NUL character.
        let (cert, _) = CertBuilder::general_purpose(Some("alice"))
            .generate()?;
        let mut signer = cert.primary_key().key().clone()
            .parts_into_secret()?.into_keypair()?;
        let rev = SignatureBuilder::new(SignatureType::KeyRevocation)
            .sign_direct_key(&mut signer, cert.primary_key().key())?;
        assert!(rev.reason_for_revocation().is_none());
        let subkey = cert.keys().subkeys().next().unwrap().key().clone();
        let subkey_rev = SubkeyRevocationBuilder::new()
            .set_reason_for_revocation(ReasonForRevocation::KeyCompromised,
                                       b"NUL\x00NUL")?
            .build(&mut signer, &cert, &subkey, None)?;
        let (cert, _) = cert.insert_packets(vec![
            Packet::from(rev),
            Packet::from(subkey_rev),
        ])?;

        let ctx = ctx_with_certs(&[&cert]);

        let key = locate(ctx, &cert.fingerprint());
        let sig = revocation_signature(key);
        assert!(! sig.is_null());
        assert_eq!(get_revocation_reason(sig), ("".to_string(), b"".to_vec()));

        // `code` and `reason` are optional.
        let r = unsafe {
            rnp_signature_get_revocation_reason(
                sig, std::ptr::null_mut(), std::ptr::null_mut())
        };
        assert_eq!(r, RNP_SUCCESS);
        let mut code: *mut c_char = std::ptr::null_mut();
        let r = unsafe {
            rnp_signature_get_revocation_reason(
                sig, &mut code as *mut *mut _, std::ptr::null_mut())
        };
        assert_eq!(r, RNP_SUCCESS);
        assert!(! code.is_null());
        unsafe { crate::buffer::rnp_buffer_destroy(code as *mut _) };
        let mut reason: *mut c_char = std::ptr::null_mut();
        let r = unsafe {
            rnp_signature_get_revocation_reason(
                sig, std::ptr::null_mut(), &mut reason as *mut *mut _)
        };
        assert_eq!(r, RNP_SUCCESS);
        assert!(! reason.is_null());
        unsafe { crate::buffer::rnp_buffer_destroy(reason as *mut _) };

        // The signature is not.
        let r = unsafe {
            rnp_signature_get_revocation_reason(
                std::ptr::null(), &mut code as *mut *mut _,
                &mut reason as *mut *mut _)
        };
        assert_eq!(r, RNP_ERROR_NULL_POINTER);

        let r = unsafe { rnp_signature_handle_destroy(sig) };
        assert_eq!(r, RNP_SUCCESS);

        // A signature that is not a revocation has no reason either.
        let mut count = 0;
        let r = unsafe {
            rnp_key_get_signature_count(key, &mut count as *mut _)
        };
        assert_eq!(r, RNP_SUCCESS);
        let mut direct_key_sigs = 0;
        for i in 0..count {
            let mut sig: *mut RnpSignature = std::ptr::null_mut();
            let r = unsafe {
                rnp_key_get_signature_at(key, i, &mut sig as *mut *mut _)
            };
            assert_eq!(r, RNP_SUCCESS);
            assert!(! sig.is_null());
            if unsafe { &(*sig) }.typ() == SignatureType::DirectKey {
                direct_key_sigs += 1;
                assert_eq!(get_revocation_reason(sig),
                           ("".to_string(), b"".to_vec()));
            }
            let r = unsafe { rnp_signature_handle_destroy(sig) };
            assert_eq!(r, RNP_SUCCESS);
        }
        assert!(direct_key_sigs > 0);
        let r = unsafe { rnp_key_handle_destroy(key) };
        assert_eq!(r, RNP_SUCCESS);

        // We replace NUL characters.
        let key = locate(ctx, &subkey.fingerprint());
        let sig = revocation_signature(key);
        assert!(! sig.is_null());
        assert_eq!(get_revocation_reason(sig),
                   ("compromised".to_string(), b"NUL_NUL".to_vec()));
        let r = unsafe { rnp_signature_handle_destroy(sig) };
        assert_eq!(r, RNP_SUCCESS);
        let r = unsafe { rnp_key_handle_destroy(key) };
        assert_eq!(r, RNP_SUCCESS);

        let r = unsafe { rnp_ffi_destroy(ctx) };
        assert_eq!(r, RNP_SUCCESS);
        Ok(())
    }

    /// RNP's names of the signature types of RFC 9580, Section 5.2.1
    /// (Table 4), from the documentation of rnp_signature_get_type in
    /// RNP 0.18.1's rnp.h.
    const RNP_SIGNATURE_TYPES: &[(u8, &str)] = &[
        (0x00, "binary"),
        (0x01, "text"),
        (0x02, "standalone"),
        (0x10, "certification (generic)"),
        (0x11, "certification (persona)"),
        (0x12, "certification (casual)"),
        (0x13, "certification (positive)"),
        (0x18, "subkey binding"),
        (0x19, "primary key binding"),
        (0x1F, "direct"),
        (0x20, "key revocation"),
        (0x28, "subkey revocation"),
        (0x30, "certification revocation"),
        (0x40, "timestamp"),
        (0x50, "third-party"),
    ];

    /// Returns the signature's type according to
    /// rnp_signature_get_type.
    fn get_signature_type(sig: *const RnpSignature) -> String {
        use std::ffi::CStr;
        use crate::signature::rnp_signature_get_type;

        let mut typ: *mut c_char = std::ptr::null_mut();
        let r = unsafe {
            rnp_signature_get_type(sig, &mut typ as *mut *mut _)
        };
        assert_eq!(r, RNP_SUCCESS);
        assert!(! typ.is_null());
        let result = unsafe { CStr::from_ptr(typ) }.to_str().unwrap()
            .to_string();
        unsafe { crate::buffer::rnp_buffer_destroy(typ as *mut _) };
        result
    }

    /// rnp_signature_get_type returns RNP's name for each signature
    /// type that RNP knows, and "unknown" for every other type, as
    /// RNP 0.18.1 does (its documentation says "unknown: " followed
    /// by the number, but its implementation returns "unknown").
    #[test]
    fn signature_type_names() -> openpgp::Result<()> {
        use openpgp::cert::CertBuilder;
        use openpgp::packet::signature::SignatureBuilder;
        use openpgp::types::{HashAlgorithm, SignatureType};
        use crate::signature::rnp_signature_get_type;

        let (cert, _) = CertBuilder::new().generate()?;
        let mut signer = cert.primary_key().key().clone()
            .parts_into_secret()?.into_keypair()?;

        let mut known = 0;
        for n in 0..=255u8 {
            let typ = SignatureType::from(n);
            assert_eq!(u8::from(typ), n);
            let hash = HashAlgorithm::SHA256.context()?
                .for_signature(signer.public().version());
            let sig = SignatureBuilder::new(typ)
                .sign_hash(&mut signer, hash)?;
            assert_eq!(u8::from(sig.typ()), n);

            let expected = RNP_SIGNATURE_TYPES.iter()
                .find(|(id, _)| *id == n)
                .map(|(_, name)| *name);
            if expected.is_some() {
                known += 1;
            }
            let sig = RnpSignature::new(std::ptr::null(), sig, None);
            assert_eq!(get_signature_type(&sig as *const _),
                       expected.unwrap_or("unknown"),
                       "type {:#04x}", n);
        }
        assert_eq!(known, RNP_SIGNATURE_TYPES.len());

        // NULL pointers.
        let hash = HashAlgorithm::SHA256.context()?
            .for_signature(signer.public().version());
        let sig = SignatureBuilder::new(SignatureType::Binary)
            .sign_hash(&mut signer, hash)?;
        let sig = RnpSignature::new(std::ptr::null(), sig, None);
        let mut typ: *mut c_char = std::ptr::null_mut();
        let r = unsafe {
            rnp_signature_get_type(std::ptr::null(),
                                   &mut typ as *mut *mut _)
        };
        assert_eq!(r, RNP_ERROR_NULL_POINTER);
        assert!(typ.is_null());
        let r = unsafe {
            rnp_signature_get_type(&sig as *const _, std::ptr::null_mut())
        };
        assert_eq!(r, RNP_ERROR_NULL_POINTER);

        Ok(())
    }

    /// The types of the signatures that rnp_key_get_signature_at and
    /// rnp_uid_get_signature_at return, the way Thunderbird looks for
    /// a hard revocation (RNP.isHardRevoked): a key revocation on the
    /// primary key, a subkey revocation on the subkey.
    #[test]
    fn signature_types_of_a_certificate() -> openpgp::Result<()> {
        use std::collections::BTreeSet;
        use openpgp::cert::CertBuilder;
        use openpgp::packet::signature::SignatureBuilder;
        use openpgp::types::SignatureType;
        use crate::signature::rnp_signature_handle_destroy;
        use crate::userid::{
            RnpUserID,
            rnp_uid_get_signature_at,
            rnp_uid_get_signature_count,
            rnp_uid_handle_destroy,
        };

        let (cert, _) = CertBuilder::general_purpose(Some("alice"))
            .generate()?;
        let mut signer = cert.primary_key().key().clone()
            .parts_into_secret()?.into_keypair()?;
        let subkey = cert.keys().subkeys().next().unwrap().key().clone();
        let subkey_rev = SubkeyRevocationBuilder::new()
            .set_reason_for_revocation(ReasonForRevocation::KeyCompromised,
                                       b"")?
            .build(&mut signer, &cert, &subkey, None)?;
        let rev = CertRevocationBuilder::new()
            .set_reason_for_revocation(ReasonForRevocation::KeyRetired, b"")?
            .build(&mut signer, &cert, None)?;

        // A third-party certification of the user ID.
        let (bob, _) = CertBuilder::new().generate()?;
        let mut bob_signer = bob.primary_key().key().clone()
            .parts_into_secret()?.into_keypair()?;
        let userid = cert.userids().next().unwrap().userid().clone();
        let certification =
            SignatureBuilder::new(SignatureType::GenericCertification)
            .sign_userid_binding(&mut bob_signer, cert.primary_key().key(),
                                 &userid)?;

        let (cert, _) = cert.insert_packets(vec![
            Packet::from(subkey_rev),
            Packet::from(rev),
            Packet::from(userid),
            Packet::from(certification),
        ])?;

        // What Sequoia says, using RNP's names.
        let names = |sigs: &mut dyn Iterator<Item = &Signature>| {
            sigs.map(|s| {
                let n = u8::from(s.typ());
                RNP_SIGNATURE_TYPES.iter().find(|(id, _)| *id == n)
                    .map(|(_, name)| name.to_string())
                    .unwrap_or_else(|| "unknown".into())
            })
                .collect::<BTreeSet<_>>()
        };
        let set = |names: &[&str]| {
            names.iter().map(|n| n.to_string()).collect::<BTreeSet<_>>()
        };

        let ctx = ctx_with_certs(&[&cert]);

        // The signatures of the keys.
        let key_types = |fp: &openpgp::Fingerprint| {
            let key = locate(ctx, fp);
            let mut count = 0;
            let r = unsafe {
                rnp_key_get_signature_count(key, &mut count as *mut _)
            };
            assert_eq!(r, RNP_SUCCESS);
            let mut types = BTreeSet::new();
            for i in 0..count {
                let mut sig: *mut RnpSignature = std::ptr::null_mut();
                let r = unsafe {
                    rnp_key_get_signature_at(key, i, &mut sig as *mut *mut _)
                };
                assert_eq!(r, RNP_SUCCESS);
                types.insert(get_signature_type(sig));
                let r = unsafe { rnp_signature_handle_destroy(sig) };
                assert_eq!(r, RNP_SUCCESS);
            }
            let r = unsafe { rnp_key_handle_destroy(key) };
            assert_eq!(r, RNP_SUCCESS);
            types
        };

        let primary = key_types(&cert.fingerprint());
        assert!(primary.contains("key revocation"), "{:?}", primary);
        assert_eq!(primary, names(&mut cert.primary_key().signatures()));

        let subkey = key_types(&subkey.fingerprint());
        assert_eq!(subkey, set(&["subkey binding", "subkey revocation"]));

        // The signatures of the user ID.
        let key = locate(ctx, &cert.fingerprint());
        let mut uid: *mut RnpUserID = std::ptr::null_mut();
        let r = unsafe {
            rnp_key_get_uid_handle_at(key, 0, &mut uid as *mut *mut _)
        };
        assert_eq!(r, RNP_SUCCESS);
        let mut count = 0;
        let r = unsafe {
            rnp_uid_get_signature_count(uid, &mut count as *mut _)
        };
        assert_eq!(r, RNP_SUCCESS);
        let mut types = BTreeSet::new();
        for i in 0..count {
            let mut sig: *mut RnpSignature = std::ptr::null_mut();
            let r = unsafe {
                rnp_uid_get_signature_at(uid, i, &mut sig as *mut *mut _)
            };
            assert_eq!(r, RNP_SUCCESS);
            types.insert(get_signature_type(sig));
            let r = unsafe { rnp_signature_handle_destroy(sig) };
            assert_eq!(r, RNP_SUCCESS);
        }
        assert_eq!(types, set(&["certification (generic)",
                                "certification (positive)"]));
        let r = unsafe { rnp_uid_handle_destroy(uid) };
        assert_eq!(r, RNP_SUCCESS);
        let r = unsafe { rnp_key_handle_destroy(key) };
        assert_eq!(r, RNP_SUCCESS);

        let r = unsafe { rnp_ffi_destroy(ctx) };
        assert_eq!(r, RNP_SUCCESS);
        Ok(())
    }

    #[test]
    fn time_to_supersede_cases() {
        let second = Duration::new(1, 0);
        let t = UNIX_EPOCH + Duration::new(1_800_000_000, 0);

        // Within the second of the superseded signature, we have to
        // wait for the next one.
        assert_eq!(time_to_supersede(t, t), Some(second));
        assert_eq!(time_to_supersede(t, t + Duration::new(0, 250_000_000)),
                   Some(Duration::new(0, 750_000_000)));
        assert_eq!(time_to_supersede(t, t + Duration::new(0, 999_999_999)),
                   Some(Duration::new(0, 1)));

        // From the next second on, a new signature is newer.
        assert_eq!(time_to_supersede(t, t + second), None);
        assert_eq!(time_to_supersede(t, t + Duration::new(1, 1)), None);
        assert_eq!(time_to_supersede(t, t + Duration::new(24 * 60 * 60, 0)),
                   None);

        // If the superseded signature is ahead of the clock, we
        // don't wait.
        assert_eq!(time_to_supersede(t, t - Duration::new(0, 1)), None);
        assert_eq!(time_to_supersede(t, t - second), None);
        assert_eq!(time_to_supersede(t, t - Duration::new(24 * 60 * 60, 0)),
                   None);
    }

    const DAY: u32 = 24 * 60 * 60;

    /// Creates a certificate with secret keys whose signatures are a
    /// day old.
    fn day_old_key() -> openpgp::Result<Cert> {
        use openpgp::cert::CertBuilder;

        let (cert, _) = CertBuilder::new()
            .set_creation_time(
                SystemTime::now() - Duration::new(DAY as u64, 0))
            .add_userid("alice")
            .add_userid("alice@example.org")
            .add_signing_subkey()
            .add_transport_encryption_subkey()
            .generate()?;
        assert_eq!(cert.keys().count(), 3);
        Ok(cert)
    }

    /// Creates a context and imports the certificate with its secret
    /// keys.
    fn ctx_with_tsk(cert: &Cert) -> openpgp::Result<*mut RnpContext> {
        let mut ctx: *mut RnpContext = std::ptr::null_mut();
        let r = unsafe {
            rnp_ffi_create(
                &mut ctx as *mut *mut _,
                b"GPG\x00".as_ptr() as *const c_char,
                b"GPG\x00".as_ptr() as *const c_char)
        };
        assert_eq!(r, RNP_SUCCESS);

        let buffer = cert.as_tsk().to_vec()?;
        let mut input: *mut RnpInput = std::ptr::null_mut();
        let r = unsafe {
            rnp_input_from_memory(
                &mut input as *mut *mut _,
                buffer.as_ptr(), buffer.len(), false)
        };
        assert_eq!(r, RNP_SUCCESS);
        let r = unsafe {
            rnp_import_keys(
                ctx, input,
                RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS,
                std::ptr::null_mut() as *mut *mut _)
        };
        assert_eq!(r, RNP_SUCCESS);
        let r = unsafe { rnp_input_destroy(input) };
        assert_eq!(r, RNP_SUCCESS);

        Ok(ctx)
    }

    /// Changes the key's expiration using a new key handle, like
    /// Thunderbird does.
    fn set_expiration(ctx: *mut RnpContext, fp: &openpgp::Fingerprint,
                      expiry: u32)
    {
        let key = locate(ctx, fp);
        let r = unsafe { rnp_key_set_expiration(key, expiry) };
        assert_eq!(r, RNP_SUCCESS);
        let r = unsafe { rnp_key_handle_destroy(key) };
        assert_eq!(r, RNP_SUCCESS);
    }

    /// Returns the key's expiration using a new key handle.
    fn get_expiration(ctx: *mut RnpContext, fp: &openpgp::Fingerprint)
                      -> u32
    {
        let key = locate(ctx, fp);
        let mut expiration = u32::MAX;
        let r = unsafe {
            rnp_key_get_expiration(key, &mut expiration as *mut _)
        };
        assert_eq!(r, RNP_SUCCESS);
        let r = unsafe { rnp_key_handle_destroy(key) };
        assert_eq!(r, RNP_SUCCESS);
        expiration
    }

    /// Waits for the start of a second, if we are not near it.
    ///
    /// The changes a test makes after it take a few milliseconds.
    /// They fall into the same second unless rnp_key_set_expiration
    /// waits.
    fn wait_for_start_of_second() {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap()
            .subsec_nanos();
        if nanos > 100_000_000 {
            std::thread::sleep(Duration::new(0, 1_000_000_000 - nanos));
        }
    }

    /// Asserts that there are `n` signatures, and that no two of
    /// them have the same creation time.
    fn assert_distinct_creation_times<'a, I>(sigs: I, n: usize)
        where I: Iterator<Item = &'a Signature>
    {
        let mut times = sigs
            .map(|sig| sig.signature_creation_time().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(times.len(), n);
        times.sort();
        times.dedup();
        assert_eq!(times.len(), n, "signatures with the same creation time");
    }

    #[test]
    fn set_expiration_twice_within_a_second() -> openpgp::Result<()> {
        // Thunderbird's test browser_expiredKey.js sets a key's
        // expiration to ten days and then to none, for the primary
        // key and a subkey.  If both changes happen within a second,
        // the second change must take effect nevertheless.
        let cert = day_old_key()?;
        let ctx = ctx_with_tsk(&cert)?;
        let fps = cert.keys().map(|ka| ka.key().fingerprint())
            .collect::<Vec<_>>();

        for fp in fps.iter() {
            assert_eq!(get_expiration(ctx, fp), 0);
        }

        wait_for_start_of_second();

        let expirations = [10 * DAY, 0, 20 * DAY];
        for expiry in expirations {
            for fp in fps.iter() {
                set_expiration(ctx, fp, expiry);
            }
            for fp in fps.iter() {
                assert_eq!(get_expiration(ctx, fp), expiry);
            }
        }

        // Every change added a self signature to each component, and
        // each of them is newer than the one it superseded.
        {
            let n = 1 + expirations.len();
            let ks = unsafe { &mut *ctx }.certs.read();
            let cert = ks.by_primary_fp(&cert.fingerprint()).unwrap();
            assert_distinct_creation_times(
                cert.primary_key().self_signatures(), n);
            assert_eq!(cert.userids().count(), 2);
            for ua in cert.userids() {
                assert_distinct_creation_times(ua.self_signatures(), n);
            }
            assert_eq!(cert.keys().subkeys().count(), 2);
            for ka in cert.keys().subkeys() {
                assert_distinct_creation_times(ka.self_signatures(), n);
            }
        }

        let r = unsafe { rnp_ffi_destroy(ctx) };
        assert_eq!(r, RNP_SUCCESS);
        Ok(())
    }

    #[test]
    fn set_subkey_expiration_twice_within_a_second() -> openpgp::Result<()> {
        // Like set_expiration_twice_within_a_second, but only a
        // subkey's expiration changes, so the primary key's
        // signatures don't make us wait.
        let cert = day_old_key()?;
        let ctx = ctx_with_tsk(&cert)?;

        for ka in cert.keys().subkeys() {
            let fp = ka.key().fingerprint();
            assert_eq!(get_expiration(ctx, &fp), 0);

            wait_for_start_of_second();

            let expirations = [10 * DAY, 0, 20 * DAY];
            for expiry in expirations {
                set_expiration(ctx, &fp, expiry);
                assert_eq!(get_expiration(ctx, &fp), expiry);
            }

            let ks = unsafe { &mut *ctx }.certs.read();
            let cert = ks.by_primary_fp(&cert.fingerprint()).unwrap();
            let ka = cert.keys().subkeys().key_handle(fp.clone()).nth(0)
                .unwrap();
            assert_distinct_creation_times(
                ka.self_signatures(), 1 + expirations.len());
        }

        // The primary key was not changed.
        assert_eq!(get_expiration(ctx, &cert.fingerprint()), 0);
        {
            let ks = unsafe { &mut *ctx }.certs.read();
            let cert = ks.by_primary_fp(&cert.fingerprint()).unwrap();
            assert_eq!(cert.primary_key().self_signatures().count(), 1);
        }

        let r = unsafe { rnp_ffi_destroy(ctx) };
        assert_eq!(r, RNP_SUCCESS);
        Ok(())
    }

    #[test]
    fn set_expiration_after_another_self_signature() -> openpgp::Result<()> {
        use openpgp::packet::signature::SignatureBuilder;
        use openpgp::types::SignatureType;

        // The signatures that a change of the primary key's
        // expiration supersedes need not have the same age.  We have
        // to wait if any of them was made in this second.
        for new_userid in [true, false] {
            let cert = day_old_key()?;
            let mut signer = cert.primary_key().key().clone()
                .parts_into_secret()?.into_keypair()?;

            wait_for_start_of_second();

            let now = SystemTime::now();
            let (cert, userids) = if new_userid {
                // A new user ID.  The direct key signature and the
                // binding signatures of the other user IDs are a day
                // old.
                let userid = UserID::from("bob");
                let sig =
                    SignatureBuilder::new(SignatureType::PositiveCertification)
                    .set_signature_creation_time(now)?
                    .sign_userid_binding(&mut signer, None, &userid)?;
                (cert.insert_packets(
                    vec![Packet::from(userid), sig.into()])?.0, 3)
            } else {
                // A new direct key signature.  The binding signatures
                // of the user IDs are a day old.
                let template =
                    cert.primary_key().self_signatures().next().unwrap();
                let sig = SignatureBuilder::from(template.clone())
                    .set_signature_creation_time(now)?
                    .sign_direct_key(&mut signer, None)?;
                (cert.insert_packets(vec![Packet::from(sig)])?.0, 2)
            };

            let ctx = ctx_with_tsk(&cert)?;
            let fp = cert.fingerprint();
            assert_eq!(get_expiration(ctx, &fp), 0);

            set_expiration(ctx, &fp, 10 * DAY);
            assert_eq!(get_expiration(ctx, &fp), 10 * DAY);

            {
                let ks = unsafe { &mut *ctx }.certs.read();
                let cert = ks.by_primary_fp(&fp).unwrap();
                assert_distinct_creation_times(
                    cert.primary_key().self_signatures(),
                    if new_userid { 2 } else { 3 });
                assert_eq!(cert.userids().count(), userids);
                for ua in cert.userids() {
                    assert_distinct_creation_times(ua.self_signatures(), 2);
                }
            }

            let r = unsafe { rnp_ffi_destroy(ctx) };
            assert_eq!(r, RNP_SUCCESS);
        }
        Ok(())
    }

    const RNP_ERROR_GENERIC: u32 =
        crate::error::RNP_ERROR_GENERIC.as_u32();
    const RNP_ERROR_BAD_PARAMETERS: u32 =
        crate::error::RNP_ERROR_BAD_PARAMETERS.as_u32();
    const RNP_ERROR_NO_SUITABLE_KEY: u32 =
        crate::error::RNP_ERROR_NO_SUITABLE_KEY.as_u32();

    /// Calls a function that returns a string in a buffer that the
    /// caller has to free.
    fn get_string<F>(f: F) -> std::result::Result<String, RnpResult>
        where F: FnOnce(*mut *mut c_char) -> RnpResult
    {
        let mut s: *mut c_char = std::ptr::null_mut();
        let r = f(&mut s as *mut *mut _);
        if r != RNP_SUCCESS {
            assert!(s.is_null());
            return Err(r);
        }
        assert!(! s.is_null());
        let result = unsafe {
            std::ffi::CStr::from_ptr(s).to_str().unwrap().to_string()
        };
        unsafe { crate::buffer::rnp_buffer_destroy(s as *mut _) };
        Ok(result)
    }

    /// Looks up the key by the given kind of identifier.  Returns
    /// NULL if there is no such key.
    fn locate_by(ctx: *mut RnpContext, kind: &str, id: &str)
                 -> *mut RnpKey
    {
        let kind = CString::new(kind).unwrap();
        let id = CString::new(id).unwrap();
        // Initialize it with something that is not NULL so that we
        // notice that the function stores NULL.
        let mut key = std::ptr::NonNull::<RnpKey>::dangling().as_ptr();
        let r = unsafe {
            rnp_locate_key(ctx, kind.as_ptr(), id.as_ptr(),
                           &mut key as *mut *mut _)
        };
        assert_eq!(r, RNP_SUCCESS);
        key
    }

    /// Returns all identifiers of the given kind.
    fn identifiers(ctx: *mut RnpContext, kind: &str) -> Vec<String> {
        use crate::iter::*;

        let kind = CString::new(kind).unwrap();
        let mut iter: *mut RnpIdentifierIterator = std::ptr::null_mut();
        let r = unsafe {
            rnp_identifier_iterator_create(
                ctx, &mut iter as *mut *mut _, kind.as_ptr())
        };
        assert_eq!(r, RNP_SUCCESS);

        let mut ids = Vec::new();
        loop {
            let mut id: *const c_char = std::ptr::null();
            let r = unsafe {
                rnp_identifier_iterator_next(iter, &mut id as *mut *const _)
            };
            assert_eq!(r, RNP_SUCCESS);
            if id.is_null() {
                break;
            }
            ids.push(unsafe {
                std::ffi::CStr::from_ptr(id).to_str().unwrap().to_string()
            });
            unsafe { crate::buffer::rnp_buffer_destroy(id as *mut _) };
        }

        let r = unsafe { rnp_identifier_iterator_destroy(iter) };
        assert_eq!(r, RNP_SUCCESS);
        ids
    }

    fn get_alg(key: *mut RnpKey) -> String {
        get_string(|s| unsafe { rnp_key_get_alg(key, s) }).unwrap()
    }

    fn get_fprint(key: *mut RnpKey) -> String {
        get_string(|s| unsafe { rnp_key_get_fprint(key, s) }).unwrap()
    }

    fn get_bits(key: *mut RnpKey) -> std::result::Result<u32, RnpResult> {
        let mut bits: u32 = 0;
        let r = unsafe { rnp_key_get_bits(key, &mut bits as *mut _) };
        if r == RNP_SUCCESS { Ok(bits) } else { Err(r) }
    }

    fn is_sub(key: *mut RnpKey) -> bool {
        let mut sub = false;
        let r = unsafe { rnp_key_is_sub(key, &mut sub as *mut _) };
        assert_eq!(r, RNP_SUCCESS);
        sub
    }

    /// What the keys of RFC 9980, Appendix A report.
    ///
    /// Nothing here depends on whether the cryptographic backend
    /// supports the algorithms: these are properties of the key
    /// packets.  Whether the certificates are valid is a different
    /// matter, and not tested here.
    #[test]
    fn rfc9980_key_properties() -> openpgp::Result<()> {
        use crate::testdata::rfc9980;

        for v in rfc9980::VECTORS {
            let cert = v.cert();
            assert_eq!(cert.keys().count(), 2, "{}", v.section);
            let ctx = ctx_with_certs(&[&cert]);

            for (i, expected) in v.keys().into_iter().enumerate() {
                let key = locate_by(ctx, "fingerprint", expected.fingerprint);
                assert!(! key.is_null(), "{}", v.section);

                assert_eq!(is_sub(key), i == 1, "{}", v.section);
                assert_eq!(get_fprint(key), expected.fingerprint,
                           "{}", v.section);

                // RFC 9580, Section 5.5.4.2 and 5.5.4.3.
                let keyid = match v.version {
                    4 => &expected.fingerprint[24..],
                    6 => &expected.fingerprint[..16],
                    _ => unreachable!(),
                };
                assert_eq!(
                    get_string(|s| unsafe { rnp_key_get_keyid(key, s) }),
                    Ok(keyid.to_string()), "{}", v.section);

                let mut version: u32 = 0;
                let r = unsafe {
                    rnp_key_get_version(key, &mut version as *mut _)
                };
                assert_eq!(r, RNP_SUCCESS);
                assert_eq!(version, v.version, "{}", v.section);

                assert_eq!(get_alg(key), expected.name, "{}", v.section);
                assert_eq!(get_bits(key), Ok(expected.bits),
                           "{}", v.section);

                assert_eq!(
                    get_string(|s| unsafe { rnp_key_get_grip(key, s) }),
                    Ok(expected.grip.to_string()), "{}", v.section);
                assert_eq!(
                    get_string(|s| unsafe {
                        rnp_key_get_primary_grip(key, s)
                    }),
                    Ok(v.primary.grip.to_string()), "{}", v.section);

                // Like RNP, we don't report a curve for the
                // algorithms from RFC 9980.
                if expected.algo >= 30 {
                    assert_eq!(
                        get_string(|s| unsafe { rnp_key_get_curve(key, s) }),
                        Err(RNP_ERROR_BAD_PARAMETERS), "{}", v.section);
                }

                // The other identifiers find the same key.
                for (kind, id) in [("grip", expected.grip), ("keyid", keyid)] {
                    let other = locate_by(ctx, kind, id);
                    assert!(! other.is_null(), "{}: {}", v.section, kind);
                    assert_eq!(get_fprint(other), expected.fingerprint,
                               "{}: {}", v.section, kind);
                    let r = unsafe { rnp_key_handle_destroy(other) };
                    assert_eq!(r, RNP_SUCCESS);
                }

                let r = unsafe { rnp_key_handle_destroy(key) };
                assert_eq!(r, RNP_SUCCESS);
            }

            // Thunderbird enumerates the keys by keygrip.
            assert_eq!(identifiers(ctx, "grip"), &[v.primary.grip],
                       "{}", v.section);
            assert_eq!(identifiers(ctx, "fingerprint"),
                       &[v.primary.fingerprint],
                       "{}", v.section);

            let r = unsafe { rnp_ffi_destroy(ctx) };
            assert_eq!(r, RNP_SUCCESS);
        }
        Ok(())
    }

    /// Keys of the algorithms of RFC 9980 are never reported as being
    /// on gpg-agent, and never handed to it for signing, even if the
    /// agent lists them.  Other keys, here the Ed25519 primary keys
    /// of Appendix A.1.1 and A.2.1, are reported as before.
    ///
    /// This depends only on the algorithm of the key, not on whether
    /// the backend supports it.
    ///
    /// rnp_key_have_secret only asks the agent once Thunderbird's
    /// profile has its encrypted passphrase file, which the tests
    /// don't have, so here it reports no secret for any key.
    #[test]
    fn rfc9980_not_on_gpg_agent() -> openpgp::Result<()> {
        use crate::testdata::rfc9980;
        use crate::op_sign::*;
        use crate::op_encrypt::*;
        use crate::{rnp_get_public_key_count, rnp_get_secret_key_count};

        let counts = |ctx: *mut RnpContext| -> (usize, usize) {
            let mut public: libc::size_t = 0;
            let mut secret: libc::size_t = 0;
            let r = unsafe {
                rnp_get_public_key_count(ctx, &mut public as *mut _)
            };
            assert_eq!(r, RNP_SUCCESS);
            let r = unsafe {
                rnp_get_secret_key_count(ctx, &mut secret as *mut _)
            };
            assert_eq!(r, RNP_SUCCESS);
            (public, secret)
        };

        let mut seen = std::collections::BTreeSet::new();
        for v in rfc9980::VECTORS {
            let cert = v.cert();
            let ctx = ctx_with_certs(&[&cert]);

            // Nothing on the agent.
            unsafe { &*ctx }.certs.write().set_keys_on_agent(None);
            let (public_none, secret_none) = counts(ctx);
            assert_eq!(secret_none, 0, "{}", v.section);

            // The agent lists every key of the certificate.
            unsafe { &*ctx }.certs.write().set_keys_on_agent(
                cert.keys().map(|k| k.key().fingerprint()));

            // Certificates are counted by their primary key.
            let classic_primary = ! (30..=36).contains(&v.primary.algo);
            let (public, secret) = counts(ctx);
            assert_eq!(secret, if classic_primary { 1 } else { 0 },
                       "{}", v.section);
            assert_eq!(public, public_none - secret, "{}", v.section);

            for expected in v.keys() {
                let pq = (30..=36).contains(&expected.algo);
                seen.insert(expected.algo);
                let what = format!("{}: {}", v.section, expected.name);

                let key = locate_by(ctx, "fingerprint", expected.fingerprint);
                assert!(! key.is_null(), "{}", what);

                let mut have_secret = true;
                let r = unsafe {
                    rnp_key_have_secret(key, &mut have_secret as *mut _)
                };
                assert_eq!(r, RNP_SUCCESS);
                assert!(! have_secret, "{}", what);

                let mut protected = ! pq;
                let r = unsafe {
                    rnp_key_is_protected(key, &mut protected as *mut _)
                };
                assert_eq!(r, RNP_SUCCESS);
                assert_eq!(protected, ! pq, "{}", what);

                assert_eq!(
                    get_string(|s| unsafe {
                        rnp_key_get_protection_type(
                            key, s as *mut *const c_char)
                    }),
                    Ok(if pq { "Unknown" } else { "None" }.to_string()),
                    "{}", what);

                // For keys on the agent, these do nothing.
                let expected_r = if pq {
                    RNP_ERROR_NO_SUITABLE_KEY
                } else {
                    RNP_SUCCESS
                };
                let password = CString::new("password").unwrap();
                let r = unsafe {
                    rnp_key_protect(key, password.as_ptr(),
                                    std::ptr::null(), std::ptr::null(),
                                    std::ptr::null(), 0)
                };
                assert_eq!(r, expected_r, "{}", what);
                let r = unsafe { rnp_key_unprotect(key, password.as_ptr()) };
                assert_eq!(r, expected_r, "{}", what);

                // Signing.
                let mut input: *mut RnpInput = std::ptr::null_mut();
                let r = unsafe {
                    rnp_input_from_memory(
                        &mut input as *mut *mut _,
                        rfc9980::SIGNED_DATA.as_ptr(),
                        rfc9980::SIGNED_DATA.len(), false)
                };
                assert_eq!(r, RNP_SUCCESS);
                let mut output: *mut crate::io::RnpOutput =
                    std::ptr::null_mut();
                let r = unsafe {
                    rnp_output_to_memory(&mut output as *mut *mut _, 0)
                };
                assert_eq!(r, RNP_SUCCESS);

                let mut op: *mut RnpOpSign = std::ptr::null_mut();
                let r = unsafe {
                    rnp_op_sign_detached_create(
                        &mut op as *mut *mut _, ctx, input, output)
                };
                assert_eq!(r, RNP_SUCCESS);
                let r = unsafe {
                    rnp_op_sign_add_signature(op, key, std::ptr::null_mut())
                };
                assert_eq!(r, expected_r, "{}", what);
                let r = unsafe { rnp_op_sign_destroy(op) };
                assert_eq!(r, RNP_SUCCESS);

                let mut op: *mut RnpOpEncrypt = std::ptr::null_mut();
                let r = unsafe {
                    rnp_op_encrypt_create(
                        &mut op as *mut *mut _, ctx, input, output)
                };
                assert_eq!(r, RNP_SUCCESS);
                let r = unsafe {
                    rnp_op_encrypt_add_signature(
                        op, key, std::ptr::null_mut())
                };
                assert_eq!(r, expected_r, "{}", what);
                let r = unsafe { rnp_op_encrypt_destroy(op) };
                assert_eq!(r, RNP_SUCCESS);

                let r = unsafe { rnp_output_destroy(output) };
                assert_eq!(r, RNP_SUCCESS);
                let r = unsafe { rnp_input_destroy(input) };
                assert_eq!(r, RNP_SUCCESS);

                let r = unsafe { rnp_key_handle_destroy(key) };
                assert_eq!(r, RNP_SUCCESS);
            }

            let r = unsafe { rnp_ffi_destroy(ctx) };
            assert_eq!(r, RNP_SUCCESS);
        }

        // The seven algorithms, and Ed25519.
        assert_eq!(seen, [27, 30, 31, 32, 33, 34, 35, 36].into());
        Ok(())
    }

    /// Enumerates a keyring with certificates of all kinds by
    /// keygrip.
    #[test]
    fn enumerate_by_keygrip() -> openpgp::Result<()> {
        use std::collections::BTreeSet;
        use openpgp::Profile;
        use openpgp::cert::CertBuilder;
        use sequoia_ipc::Keygrip;
        use crate::testdata::rfc9980;

        // A certificate with keys that GnuPG knows: the keygrips are
        // GnuPG's.
        let (v4, _) = CertBuilder::general_purpose(Some("v4"))
            .set_profile(Profile::RFC4880)?
            .generate()?;
        assert!(v4.keys().count() > 1);
        let v4_grip =
            Keygrip::of(v4.primary_key().key().mpis())?.to_string();

        // A v6 certificate with Ed25519 and X25519 keys.
        let (v6, _) = CertBuilder::general_purpose(Some("v6"))
            .set_profile(Profile::RFC9580)?
            .generate()?;
        assert!(v6.keys().count() > 1);
        assert!(Keygrip::of(v6.primary_key().key().mpis()).is_err());

        let mut certs = vec![v4.clone(), v6.clone()];
        let mut expected_fprs = BTreeSet::new();
        expected_fprs.insert(v4.fingerprint().to_hex());
        expected_fprs.insert(v6.fingerprint().to_hex());
        for v in rfc9980::VECTORS {
            certs.push(v.cert());
            expected_fprs.insert(v.primary.fingerprint.to_string());
        }
        let ctx = ctx_with_certs(&certs.iter().collect::<Vec<_>>());

        // Every certificate is listed, exactly once, by the keygrip
        // of its primary key.
        let grips = identifiers(ctx, "grip");
        assert_eq!(grips.len(), certs.len());
        assert!(grips.contains(&v4_grip));
        for v in rfc9980::VECTORS {
            assert!(grips.contains(&v.primary.grip.to_string()),
                    "{}", v.section);
        }

        let mut fprs = BTreeSet::new();
        for grip in &grips {
            let key = locate_by(ctx, "grip", grip);
            assert!(! key.is_null());
            assert!(! is_sub(key));
            assert_eq!(
                get_string(|s| unsafe { rnp_key_get_grip(key, s) }).as_ref(),
                Ok(grip));
            assert_eq!(
                get_string(|s| unsafe { rnp_key_get_primary_grip(key, s) })
                    .as_ref(),
                Ok(grip));
            // Thunderbird skips a key if this fails.
            assert!(get_bits(key).is_ok());
            fprs.insert(get_fprint(key));
            let r = unsafe { rnp_key_handle_destroy(key) };
            assert_eq!(r, RNP_SUCCESS);
        }
        assert_eq!(fprs, expected_fprs);

        // The subkeys are found by their keygrip, too, and know
        // their primary key's.
        for (cert, primary_grip) in
            [(&v4, &v4_grip),
             (&v6, &get_string(|s| unsafe {
                 rnp_key_get_grip(locate(ctx, &v6.fingerprint()), s)
             }).unwrap())]
        {
            for ka in cert.keys().subkeys() {
                let key = locate(ctx, &ka.key().fingerprint());
                let grip =
                    get_string(|s| unsafe { rnp_key_get_grip(key, s) })
                    .unwrap();
                assert!(! grips.contains(&grip));
                assert_eq!(
                    get_string(|s| unsafe {
                        rnp_key_get_primary_grip(key, s)
                    }).as_ref(),
                    Ok(primary_grip));

                let other = locate_by(ctx, "grip", &grip);
                assert!(! other.is_null());
                assert!(is_sub(other));
                assert_eq!(get_fprint(other), ka.key().fingerprint().to_hex());
                let r = unsafe { rnp_key_handle_destroy(other) };
                assert_eq!(r, RNP_SUCCESS);
                let r = unsafe { rnp_key_handle_destroy(key) };
                assert_eq!(r, RNP_SUCCESS);
            }
        }

        // The keys of the v4 certificate report what they did before
        // we knew the new algorithms.
        let key = locate(ctx, &v4.fingerprint());
        assert_eq!(get_alg(key), "EDDSA");
        assert_eq!(get_bits(key), Ok(256));
        let r = unsafe { rnp_key_handle_destroy(key) };
        assert_eq!(r, RNP_SUCCESS);

        // The keys of the v6 certificate now have a name.
        let key = locate(ctx, &v6.fingerprint());
        assert_eq!(get_alg(key), "ED25519");
        assert_eq!(get_bits(key), Ok(256));
        let r = unsafe { rnp_key_handle_destroy(key) };
        assert_eq!(r, RNP_SUCCESS);
        let mut algs = BTreeSet::new();
        for ka in v6.keys().subkeys() {
            let key = locate(ctx, &ka.key().fingerprint());
            algs.insert(get_alg(key));
            assert_eq!(get_bits(key), Ok(256));
            let r = unsafe { rnp_key_handle_destroy(key) };
            assert_eq!(r, RNP_SUCCESS);
        }
        assert_eq!(algs.into_iter().collect::<Vec<_>>(),
                   &["ED25519", "X25519"]);

        // A keygrip that no key has.
        let key = locate_by(ctx, "grip",
                            "0000000000000000000000000000000000000000");
        assert!(key.is_null());

        let r = unsafe { rnp_ffi_destroy(ctx) };
        assert_eq!(r, RNP_SUCCESS);
        Ok(())
    }

    /// A subkey using an algorithm that we do not know does no harm.
    #[test]
    fn unknown_algorithm_properties() -> openpgp::Result<()> {
        use openpgp::Profile;
        use openpgp::cert::CertBuilder;
        use openpgp::cert::SubkeyBuilder;
        use openpgp::crypto::mpi;
        use openpgp::packet::key::{Key6, PublicParts, SubordinateRole};
        use openpgp::types::{KeyFlags, PublicKeyAlgorithm};

        let (cert, _) = CertBuilder::general_purpose(Some("alice"))
            .set_profile(Profile::RFC9580)?
            .generate()?;
        let n = cert.keys().count();

        // 37 is not assigned by RFC 9580 or RFC 9980.
        let unknown: Key<PublicParts, SubordinateRole> =
            Key6::new(std::time::SystemTime::now()
                      - std::time::Duration::new(60, 0),
                      PublicKeyAlgorithm::Unknown(37),
                      mpi::PublicKey::Unknown {
                          mpis: vec![].into_boxed_slice(),
                          rest: vec![0x42; 64].into_boxed_slice(),
                      })?.into();
        let unknown_fp = unknown.fingerprint();
        let signer = cert.primary_key().key().clone()
            .parts_into_secret()?.into_keypair()?;
        let cert = SubkeyBuilder::new(
            cert.with_policy(crate::NP, None)?,
            unknown.parts_into_unspecified(),
            KeyFlags::empty().set_transport_encryption())?
            .set_primary_key_signer(signer)
            .attach_cert()?
            .strip_secret_key_material();
        assert_eq!(cert.keys().count(), n + 1);

        let ctx = ctx_with_certs(&[&cert]);

        // The certificate is listed, with all its keys.
        let grips = identifiers(ctx, "grip");
        assert_eq!(grips.len(), 1);
        let key = locate_by(ctx, "grip", &grips[0]);
        assert!(! key.is_null());
        assert_eq!(get_fprint(key), cert.fingerprint().to_hex());
        let mut subkeys: usize = 0;
        let r = unsafe {
            rnp_key_get_subkey_count(key, &mut subkeys as *mut _)
        };
        assert_eq!(r, RNP_SUCCESS);
        assert_eq!(subkeys, n);
        let r = unsafe { rnp_key_handle_destroy(key) };
        assert_eq!(r, RNP_SUCCESS);

        // The keys that we know report their properties.
        for ka in cert.keys().filter(|ka| ka.key().fingerprint() != unknown_fp)
        {
            let key = locate(ctx, &ka.key().fingerprint());
            assert!(["ED25519", "X25519"].contains(&get_alg(key).as_str()));
            assert_eq!(get_bits(key), Ok(256));
            assert!(get_string(|s| unsafe { rnp_key_get_grip(key, s) })
                    .is_ok());
            let r = unsafe { rnp_key_handle_destroy(key) };
            assert_eq!(r, RNP_SUCCESS);
        }

        // The key that we do not know has a fingerprint, and knows
        // its primary key.  It has no name, no size, and no keygrip.
        let key = locate(ctx, &unknown_fp);
        assert!(is_sub(key));
        assert_eq!(get_alg(key), "unknown");
        assert_eq!(get_bits(key), Err(RNP_ERROR_NO_SUITABLE_KEY));
        assert_eq!(get_string(|s| unsafe { rnp_key_get_grip(key, s) }),
                   Err(RNP_ERROR_GENERIC));
        assert_eq!(get_string(|s| unsafe { rnp_key_get_curve(key, s) }),
                   Err(RNP_ERROR_BAD_PARAMETERS));
        assert_eq!(
            get_string(|s| unsafe { rnp_key_get_primary_grip(key, s) })
                .as_ref(),
            Ok(&grips[0]));
        let r = unsafe { rnp_key_handle_destroy(key) };
        assert_eq!(r, RNP_SUCCESS);

        let r = unsafe { rnp_ffi_destroy(ctx) };
        assert_eq!(r, RNP_SUCCESS);
        Ok(())
    }

    use openpgp::Fingerprint;
    use openpgp::packet::key::PublicParts;
    use openpgp::parse::Parse;

    /// The user ID of the sample keys of RFC 9980, Appendix A.
    const RFC9980_USERID: &str =
        "PQC user (Test Key) <pqc-test-key@example.com>";

    /// Creates a context.
    fn new_ctx() -> *mut RnpContext {
        let mut ctx: *mut RnpContext = std::ptr::null_mut();
        let r = unsafe {
            rnp_ffi_create(
                &mut ctx as *mut *mut _,
                b"GPG\x00".as_ptr() as *const c_char,
                b"GPG\x00".as_ptr() as *const c_char)
        };
        assert_eq!(r, RNP_SUCCESS);
        ctx
    }

    /// Imports the keys like Thunderbird does.  Returns the status,
    /// and for every key the state of the public key, the state of
    /// the secret key, and the fingerprint.
    fn import_keys(ctx: *mut RnpContext, data: &[u8], flags: u32)
                   -> (RnpResult, Vec<(String, String, String)>)
    {
        let mut input: *mut RnpInput = std::ptr::null_mut();
        let r = unsafe {
            rnp_input_from_memory(
                &mut input as *mut *mut _, data.as_ptr(), data.len(), false)
        };
        assert_eq!(r, RNP_SUCCESS);

        let mut results: *mut c_char = std::ptr::null_mut();
        let status = unsafe {
            rnp_import_keys(ctx, input, flags, &mut results as *mut *mut _)
        };
        let r = unsafe { rnp_input_destroy(input) };
        assert_eq!(r, RNP_SUCCESS);

        let mut keys = Vec::new();
        if status == RNP_SUCCESS {
            assert!(! results.is_null());
            let json: serde_json::Value = serde_json::from_str(unsafe {
                std::ffi::CStr::from_ptr(results).to_str().unwrap()
            }).unwrap();
            unsafe { crate::buffer::rnp_buffer_destroy(results as *mut _) };
            for k in json["keys"].as_array().unwrap() {
                keys.push((k["public"].as_str().unwrap().to_string(),
                           k["secret"].as_str().unwrap().to_string(),
                           k["fingerprint"].as_str().unwrap().to_string()));
            }
        }
        (status, keys)
    }

    /// Creates a memory output.
    fn output_to_memory() -> *mut RnpOutput<'static> {
        let mut output: *mut RnpOutput = std::ptr::null_mut();
        let r = unsafe {
            rnp_output_to_memory(&mut output as *mut *mut _, 0)
        };
        assert_eq!(r, RNP_SUCCESS);
        output
    }

    /// Returns what has been written to the memory output, and
    /// destroys it.
    fn output_into_vec(output: *mut RnpOutput) -> Vec<u8> {
        let mut buf: *mut u8 = std::ptr::null_mut();
        let mut len: libc::size_t = 0;
        let r = unsafe {
            rnp_output_memory_get_buf(
                output, &mut buf as *mut *mut _, &mut len as *mut _, false)
        };
        assert_eq!(r, RNP_SUCCESS);
        let data = if len == 0 {
            Vec::new()
        } else {
            unsafe { std::slice::from_raw_parts(buf, len) }.to_vec()
        };
        let r = unsafe { rnp_output_destroy(output) };
        assert_eq!(r, RNP_SUCCESS);
        data
    }

    /// Exports the key.
    fn export_key(key: *mut RnpKey, flags: RnpKeyExportFlags) -> Vec<u8> {
        let output = output_to_memory();
        let r = unsafe { rnp_key_export(key, output, flags) };
        assert_eq!(r, RNP_SUCCESS);
        output_into_vec(output)
    }

    /// Saves the public or the secret keyring.
    fn save_keys(ctx: *mut RnpContext, flags: RnpLoadSaveFlags) -> Vec<u8> {
        let output = output_to_memory();
        let r = unsafe {
            crate::rnp_save_keys(
                ctx, b"GPG\x00".as_ptr() as *const c_char, output, flags)
        };
        assert_eq!(r, RNP_SUCCESS);
        output_into_vec(output)
    }

    /// Loads a keyring that has been saved by `save_keys` into a new
    /// context.
    ///
    /// The secret keyring is loaded using rnp_load_keys, like
    /// Thunderbird does.  For the public keyring, we call the
    /// function that rnp_load_keys calls to load it: in addition,
    /// rnp_load_keys imports GnuPG's keyring and starts looking for
    /// updates on the network, and a test must do neither.
    fn load_keys(pubring: &[u8], secring: &[u8]) -> *mut RnpContext {
        let ctx = new_ctx();

        let policy = unsafe { &*ctx }.policy.clone();
        unsafe { &mut *ctx }.certs.load_keyring_in_background(
            pubring.to_vec(), false, policy).unwrap();

        let mut input: *mut RnpInput = std::ptr::null_mut();
        let r = unsafe {
            rnp_input_from_memory(
                &mut input as *mut *mut _,
                secring.as_ptr(), secring.len(), false)
        };
        assert_eq!(r, RNP_SUCCESS);
        let r = unsafe {
            crate::rnp_load_keys(
                ctx, b"GPG\x00".as_ptr() as *const c_char, input,
                RNP_LOAD_SAVE_SECRET_KEYS)
        };
        assert_eq!(r, RNP_SUCCESS);
        let r = unsafe { rnp_input_destroy(input) };
        assert_eq!(r, RNP_SUCCESS);

        ctx
    }

    /// Returns the number of public and of secret keys.  This waits
    /// for the keyrings to be loaded.
    fn key_counts(ctx: *mut RnpContext) -> (usize, usize) {
        let mut public: size_t = usize::MAX;
        let r = unsafe {
            crate::rnp_get_public_key_count(ctx, &mut public as *mut _)
        };
        assert_eq!(r, RNP_SUCCESS);
        let mut secret: size_t = usize::MAX;
        let r = unsafe {
            crate::rnp_get_secret_key_count(ctx, &mut secret as *mut _)
        };
        assert_eq!(r, RNP_SUCCESS);
        (public, secret)
    }

    /// Calls a function that returns a boolean.
    fn get_bool<F>(f: F) -> bool
        where F: FnOnce(*mut bool) -> RnpResult
    {
        let mut result = false;
        let r = f(&mut result as *mut _);
        assert_eq!(r, RNP_SUCCESS);
        result
    }

    fn have_secret(key: *mut RnpKey) -> bool {
        get_bool(|b| unsafe { rnp_key_have_secret(key, b) })
    }

    fn get_protection_type(key: *mut RnpKey) -> String {
        get_string(|s| unsafe {
            rnp_key_get_protection_type(key, s as *mut *const c_char)
        }).unwrap()
    }

    /// What Thunderbird asks to decide whether a key can be used.
    #[derive(Debug, PartialEq)]
    struct KeyState {
        revoked: bool,
        /// Seconds after the creation time, zero if the key does not
        /// expire.
        expiration: u32,
        /// Zero if the key has never been valid.
        valid_till: u64,
        sign: bool,
        certify: bool,
        encrypt: bool,
        primary_uid: Option<String>,
    }

    impl KeyState {
        /// A key that does not expire, of a certificate that is valid
        /// under the policy.
        fn valid(sign: bool, certify: bool, encrypt: bool, uid: &str)
                 -> Self
        {
            KeyState {
                revoked: false,
                expiration: 0,
                valid_till: u32::MAX as u64,
                sign, certify, encrypt,
                primary_uid: Some(uid.into()),
            }
        }

        /// A key of a certificate that is not valid, neither under
        /// the policy nor at all.  This is what we report if we
        /// cannot verify the certificate's self-signatures.
        /// Thunderbird does not show such a certificate.
        fn unusable() -> Self {
            KeyState {
                revoked: true,
                expiration: 1,
                valid_till: 0,
                sign: false,
                certify: false,
                encrypt: false,
                primary_uid: None,
            }
        }

        fn of(key: *mut RnpKey) -> Self {
            let allows = |usage: &str| {
                let usage = CString::new(usage).unwrap();
                get_bool(|b| unsafe {
                    rnp_key_allows_usage(key, usage.as_ptr(), b)
                })
            };

            let mut expiration = u32::MAX;
            let r = unsafe {
                rnp_key_get_expiration(key, &mut expiration as *mut _)
            };
            assert_eq!(r, RNP_SUCCESS);

            let mut valid_till = u64::MAX;
            let r = unsafe {
                rnp_key_valid_till64(key, &mut valid_till as *mut _)
            };
            assert_eq!(r, RNP_SUCCESS);

            KeyState {
                revoked: is_revoked(key),
                expiration,
                valid_till,
                sign: allows("sign"),
                certify: allows("certify"),
                encrypt: allows("encrypt"),
                primary_uid:
                    get_string(|s| unsafe { rnp_key_get_primary_uid(key, s) })
                    .ok(),
            }
        }
    }

    /// Returns the tags of the packets.
    fn packet_tags(data: &[u8]) -> Vec<openpgp::packet::Tag> {
        openpgp::PacketPile::from_bytes(data).unwrap()
            .children().map(|p| p.tag()).collect()
    }

    /// Returns whether there is a secret key packet.
    fn has_secret_key_packets(data: &[u8]) -> bool {
        use openpgp::packet::Tag;
        packet_tags(data).into_iter()
            .any(|t| t == Tag::SecretKey || t == Tag::SecretSubkey)
    }

    /// Parses a keyring, and returns the certificates sorted by
    /// fingerprint.
    fn parse_keyring(data: &[u8]) -> openpgp::Result<Vec<Cert>> {
        let mut certs = openpgp::cert::CertParser::from_bytes(data)?
            .collect::<openpgp::Result<Vec<Cert>>>()?;
        certs.sort_by_key(|c| c.fingerprint());
        Ok(certs)
    }

    /// Returns whether Sequoia can verify the self-signatures of the
    /// test vector's certificate with the cryptographic backend that
    /// we have been built with.
    ///
    /// If it cannot, the certificate is not valid.  The tests assert
    /// what we report in either case.
    fn can_verify(v: &crate::testdata::rfc9980::TestVector) -> bool {
        use openpgp::types::PublicKeyAlgorithm;

        let supported =
            PublicKeyAlgorithm::from(v.primary.algo).is_supported();
        // Every backend has Ed25519.
        assert!(supported || v.primary.algo >= 30, "{}", v.section);
        supported
    }

    /// Imports the Transferable Secret Keys of RFC 9980, Appendix A,
    /// with and without the secret key material, and asks what
    /// Thunderbird asks about an imported key.
    #[test]
    fn rfc9980_import() -> openpgp::Result<()> {
        use crate::testdata::rfc9980;

        for v in rfc9980::VECTORS {
            let fp = v.primary.fingerprint.to_string();
            let expected = |subkey: bool| {
                if ! can_verify(v) {
                    KeyState::unusable()
                } else if subkey {
                    // The usage is taken from the key flags.  Whether
                    // the backend supports the algorithm of the
                    // subkey is not considered here.
                    KeyState::valid(false, false, true, RFC9980_USERID)
                } else {
                    KeyState::valid(true, true, false, RFC9980_USERID)
                }
            };

            // With the secret key material.
            let ctx = new_ctx();
            assert_eq!(
                import_keys(ctx, v.tsk, RNP_LOAD_SAVE_PUBLIC_KEYS
                            | RNP_LOAD_SAVE_SECRET_KEYS),
                (RNP_SUCCESS, vec![("new".into(), "new".into(), fp.clone())]),
                "{}", v.section);
            assert_eq!(
                import_keys(ctx, v.tsk, RNP_LOAD_SAVE_PUBLIC_KEYS
                            | RNP_LOAD_SAVE_SECRET_KEYS),
                (RNP_SUCCESS,
                 vec![("unchanged".into(), "unchanged".into(), fp.clone())]),
                "{}", v.section);
            assert_eq!(key_counts(ctx), (0, 1), "{}", v.section);

            for (i, k) in v.keys().into_iter().enumerate() {
                let key = locate_by(ctx, "fingerprint", k.fingerprint);
                assert!(! key.is_null(), "{}", v.section);
                assert!(have_secret(key), "{}", v.section);
                assert!(! get_bool(|b| unsafe {
                    rnp_key_is_protected(key, b)
                }), "{}", v.section);
                assert_eq!(get_protection_type(key), "None",
                           "{}", v.section);
                assert_eq!(KeyState::of(key), expected(i == 1),
                           "{}", v.section);
                let r = unsafe { rnp_key_handle_destroy(key) };
                assert_eq!(r, RNP_SUCCESS);
            }

            let r = unsafe { rnp_ffi_destroy(ctx) };
            assert_eq!(r, RNP_SUCCESS);

            // Without the secret key material.
            let ctx = new_ctx();
            assert_eq!(
                import_keys(ctx, v.tsk, RNP_LOAD_SAVE_PUBLIC_KEYS),
                (RNP_SUCCESS,
                 vec![("new".into(), "unknown".into(), fp.clone())]),
                "{}", v.section);
            assert_eq!(key_counts(ctx), (1, 0), "{}", v.section);

            for (i, k) in v.keys().into_iter().enumerate() {
                let key = locate_by(ctx, "fingerprint", k.fingerprint);
                assert!(! key.is_null(), "{}", v.section);
                assert!(! have_secret(key), "{}", v.section);
                assert_eq!(get_protection_type(key), "Unknown",
                           "{}", v.section);
                assert_eq!(KeyState::of(key), expected(i == 1),
                           "{}", v.section);
                let r = unsafe { rnp_key_handle_destroy(key) };
                assert_eq!(r, RNP_SUCCESS);
            }

            // The secret key material can be added later.
            assert_eq!(
                import_keys(ctx, v.tsk, RNP_LOAD_SAVE_PUBLIC_KEYS
                            | RNP_LOAD_SAVE_SECRET_KEYS),
                (RNP_SUCCESS,
                 vec![("updated".into(), "updated".into(), fp.clone())]),
                "{}", v.section);
            assert_eq!(key_counts(ctx), (0, 1), "{}", v.section);

            let r = unsafe { rnp_ffi_destroy(ctx) };
            assert_eq!(r, RNP_SUCCESS);
        }
        Ok(())
    }

    /// What rnp_supports_feature says about the algorithm of a
    /// primary key must agree with what we report about its
    /// certificate: the Transferable Secret Keys of RFC 9980,
    /// Appendix A, are usable if and only if the algorithm of their
    /// primary key is reported as supported.
    ///
    /// Whether we can use the encryption subkeys is not tested here.
    #[test]
    fn rfc9980_supported_algorithms() -> openpgp::Result<()> {
        use crate::features::rnp_supports_feature;
        use crate::testdata::rfc9980;

        let supports = |name: &str| {
            let name = CString::new(name).unwrap();
            get_bool(|b| unsafe {
                rnp_supports_feature(
                    b"public key algorithm\x00".as_ptr() as *const c_char,
                    name.as_ptr(), b)
            })
        };

        // The primary keys in Appendix A.
        let mut seen = std::collections::BTreeSet::new();

        for v in rfc9980::VECTORS {
            let ctx = new_ctx();
            assert_eq!(
                import_keys(ctx, v.tsk, RNP_LOAD_SAVE_PUBLIC_KEYS
                            | RNP_LOAD_SAVE_SECRET_KEYS).0,
                RNP_SUCCESS, "{}", v.section);

            let key = locate_by(ctx, "fingerprint", v.primary.fingerprint);
            assert!(! key.is_null(), "{}", v.section);
            let alg = get_alg(key);
            assert_eq!(alg, v.primary.name, "{}", v.section);
            seen.insert(alg.clone());

            if supports(&alg) {
                assert_eq!(KeyState::of(key),
                           KeyState::valid(true, true, false, RFC9980_USERID),
                           "{}: {} is reported as supported",
                           v.section, alg);
            } else {
                assert_eq!(KeyState::of(key), KeyState::unusable(),
                           "{}: {} is reported as not supported",
                           v.section, alg);
            }
            let r = unsafe { rnp_key_handle_destroy(key) };
            assert_eq!(r, RNP_SUCCESS);

            // The subkeys are ML-KEM-768+X25519 or ML-KEM-1024+X448
            // keys.  We can ask about the name that we report for
            // them, whether or not the algorithm is supported.
            let key = locate_by(ctx, "fingerprint", v.subkey.fingerprint);
            assert!(! key.is_null(), "{}", v.section);
            let alg = get_alg(key);
            assert_eq!(alg, v.subkey.name, "{}", v.section);
            assert!(alg.starts_with("ML-KEM-"), "{}", v.section);
            let _ = supports(&alg);
            let r = unsafe { rnp_key_handle_destroy(key) };
            assert_eq!(r, RNP_SUCCESS);

            let r = unsafe { rnp_ffi_destroy(ctx) };
            assert_eq!(r, RNP_SUCCESS);
        }

        // Every signing algorithm of RFC 9980 has been asked about.
        assert_eq!(seen.into_iter().collect::<Vec<_>>(),
                   &["ED25519", "ML-DSA-65+ED25519", "ML-DSA-87+ED448",
                     "SLH-DSA-SHAKE-128f", "SLH-DSA-SHAKE-128s",
                     "SLH-DSA-SHAKE-256s"]);
        Ok(())
    }

    /// Returns what rnp_signature_is_valid reports for the signatures
    /// over the key's user IDs, and for the signatures over the key.
    fn signature_validity(key: *mut RnpKey) -> (Vec<u32>, Vec<u32>) {
        use crate::signature::{
            rnp_signature_handle_destroy,
            rnp_signature_is_valid,
        };
        use crate::userid::{
            rnp_uid_get_signature_at,
            rnp_uid_get_signature_count,
            rnp_uid_handle_destroy,
        };

        let validity = |sig: *mut RnpSignature| {
            assert!(! sig.is_null());
            let valid = unsafe { rnp_signature_is_valid(sig, 0) };
            let r = unsafe { rnp_signature_handle_destroy(sig) };
            assert_eq!(r, RNP_SUCCESS);
            valid
        };

        let mut over_userids = Vec::new();
        let mut uids = 0;
        let r = unsafe { rnp_key_get_uid_count(key, &mut uids as *mut _) };
        assert_eq!(r, RNP_SUCCESS);
        for i in 0..uids {
            let mut uid: *mut RnpUserID = std::ptr::null_mut();
            let r = unsafe {
                rnp_key_get_uid_handle_at(key, i, &mut uid as *mut *mut _)
            };
            assert_eq!(r, RNP_SUCCESS);

            let mut count = 0;
            let r = unsafe {
                rnp_uid_get_signature_count(uid, &mut count as *mut _)
            };
            assert_eq!(r, RNP_SUCCESS);
            for j in 0..count {
                let mut sig: *mut RnpSignature = std::ptr::null_mut();
                let r = unsafe {
                    rnp_uid_get_signature_at(uid, j, &mut sig as *mut *mut _)
                };
                assert_eq!(r, RNP_SUCCESS);
                over_userids.push(validity(sig));
            }

            let r = unsafe { rnp_uid_handle_destroy(uid) };
            assert_eq!(r, RNP_SUCCESS);
        }

        let mut over_key = Vec::new();
        let mut count = 0;
        let r = unsafe {
            rnp_key_get_signature_count(key, &mut count as *mut _)
        };
        assert_eq!(r, RNP_SUCCESS);
        for i in 0..count {
            let mut sig: *mut RnpSignature = std::ptr::null_mut();
            let r = unsafe {
                rnp_key_get_signature_at(key, i, &mut sig as *mut *mut _)
            };
            assert_eq!(r, RNP_SUCCESS);
            over_key.push(validity(sig));
        }

        (over_userids, over_key)
    }

    /// Returns what rnp_uid_is_valid and rnp_uid_is_revoked report
    /// for the key's user IDs.
    fn userid_states(key: *mut RnpKey) -> Vec<(bool, bool)> {
        use crate::userid::{
            rnp_uid_handle_destroy,
            rnp_uid_is_revoked,
            rnp_uid_is_valid,
        };

        let mut states = Vec::new();
        let mut uids = 0;
        let r = unsafe { rnp_key_get_uid_count(key, &mut uids as *mut _) };
        assert_eq!(r, RNP_SUCCESS);
        for i in 0..uids {
            let mut uid: *mut RnpUserID = std::ptr::null_mut();
            let r = unsafe {
                rnp_key_get_uid_handle_at(key, i, &mut uid as *mut *mut _)
            };
            assert_eq!(r, RNP_SUCCESS);
            states.push((
                get_bool(|b| unsafe { rnp_uid_is_valid(uid, b) }),
                get_bool(|b| unsafe { rnp_uid_is_revoked(uid, b) }),
            ));
            let r = unsafe { rnp_uid_handle_destroy(uid) };
            assert_eq!(r, RNP_SUCCESS);
        }
        states
    }

    /// rnp_signature_is_valid reports whether Sequoia verified a
    /// signature of a certificate, and does not ask the policy.  It
    /// must reject the signatures that RFC 9980 forbids nevertheless:
    /// those using a signature algorithm of RFC 9980 and a hash
    /// algorithm with a digest size of less than 256 bits, or a
    /// signature version older than 6 (RFC 9980, Sections 5.3.1 and
    /// 6.2.1).
    ///
    /// Thunderbird uses this function to decide whether a user ID has
    /// a good self-signature.
    ///
    /// Likewise, the functions that fall back to the relaxed policy
    /// to report something about a certificate that the policy
    /// rejects must not rely on such a signature: a certificate whose
    /// only self-signature is one is reported like a certificate
    /// whose self-signature we cannot verify.
    ///
    /// Making the signatures requires a cryptographic backend that
    /// supports the algorithms.  With the other backends, this only
    /// tests that the rules do not affect other algorithms, and that
    /// a signature that we cannot verify is not reported.
    #[test]
    fn rfc9980_self_signatures() -> openpgp::Result<()> {
        use openpgp::types::{HashAlgorithm, PublicKeyAlgorithm};
        use crate::testdata::key_version_binding::*;
        use crate::testdata::rfc9980::*;
        use crate::testdata::signatures::*;

        const RNP_ERROR_SIGNATURE_INVALID: u32 =
            crate::error::RNP_ERROR_SIGNATURE_INVALID.as_u32();

        // Returns what rnp_signature_is_valid reports for the
        // signatures over the user IDs of the certificate, and for
        // the signatures over each of its keys.
        let validity = |cert: &Cert| {
            let ctx = ctx_with_certs(&[cert]);
            let mut result = Vec::new();
            for (i, ka) in cert.keys().enumerate() {
                let key = locate(ctx, &ka.key().fingerprint());
                let (over_userids, over_key) = signature_validity(key);
                if i == 0 {
                    // The primary key.
                    result.push(over_userids);
                }
                result.push(over_key);
                let r = unsafe { rnp_key_handle_destroy(key) };
                assert_eq!(r, RNP_SUCCESS);
            }
            let r = unsafe { rnp_ffi_destroy(ctx) };
            assert_eq!(r, RNP_SUCCESS);
            result
        };

        // The certificates of Appendix A.  Their signatures are all
        // made by the primary key: a self-signature over the user ID,
        // a direct key signature in the v6 certificates, and the
        // binding signature of the subkey.
        for v in VECTORS {
            let algo = PublicKeyAlgorithm::from(v.primary.algo);
            let expected = if algo.is_supported() {
                vec![RNP_SUCCESS]
            } else {
                // We cannot verify them, and they are not listed.
                vec![]
            };
            if let (true, Some(has)) =
                ((30..=34).contains(&v.primary.algo), backend_has_rfc9980())
            {
                assert_eq!(algo.is_supported(), has, "{}", v.section);
            }

            let direct = if v.version == 6 { expected.clone() } else { vec![] };
            assert_eq!(validity(&v.cert()),
                       vec![expected.clone(), direct, expected],
                       "{}", v.section);
        }

        // A self-signature using the given hash algorithm, made by
        // the v6 primary keys of Appendix A.
        let mut tested = Vec::new();
        for v in VECTORS {
            let algo = PublicKeyAlgorithm::from(v.primary.algo);
            let rfc9980 = (30..=34).contains(&v.primary.algo);
            if v.version != 6 {
                assert!(! rfc9980);
                continue;
            }
            if ! can_sign_using(algo) {
                assert!(rfc9980);
                eprintln!("not making signatures using {} with {}, not \
                           testing a self-signature",
                          algo, openpgp::crypto::backend());
                continue;
            }

            for (hash_algo, good) in [(HashAlgorithm::SHA256, true),
                                      (HashAlgorithm::SHA224, ! rfc9980)]
            {
                let cert = cert_with_self_signature(v.tsk, hash_algo)?;
                let sig = cert.userids().next().unwrap()
                    .self_signatures().next().unwrap();
                assert_eq!(sig.version(), 6);
                assert_eq!(validity(&cert),
                           vec![vec![if good {
                               RNP_SUCCESS
                           } else {
                               RNP_ERROR_SIGNATURE_INVALID
                           }], vec![]],
                           "{}, {}", v.section, hash_algo);

                // And what we report about the key and its user ID.
                // If the policy and the relaxed policy reject the
                // self-signature, the certificate has never been
                // valid, and its user ID is not shown.
                let ctx = ctx_with_certs(&[&cert]);
                let key = locate(ctx, &cert.fingerprint());
                let state = KeyState::of(key);
                if good {
                    assert_eq!(state,
                               KeyState::valid(true, true, false, USERID),
                               "{}, {}", v.section, hash_algo);
                    assert_eq!(userid_states(key), vec![(true, false)],
                               "{}, {}", v.section, hash_algo);
                    assert_eq!(identifiers(ctx, "userid"), vec![USERID],
                               "{}, {}", v.section, hash_algo);
                } else {
                    assert_eq!(state, KeyState::unusable(),
                               "{}, {}", v.section, hash_algo);
                    assert_eq!(userid_states(key), vec![(false, true)],
                               "{}, {}", v.section, hash_algo);
                    assert!(identifiers(ctx, "userid").is_empty(),
                            "{}, {}", v.section, hash_algo);
                }
                let r = unsafe { rnp_key_handle_destroy(key) };
                assert_eq!(r, RNP_SUCCESS);
                let r = unsafe { rnp_ffi_destroy(ctx) };
                assert_eq!(r, RNP_SUCCESS);
            }
            tested.push(v.primary.algo);
        }
        match expected_signers() {
            Some(expected) => assert_eq!(tested, expected),
            None => assert!(tested.contains(&27)),
        }

        // A v4 self-signature, made by a v4 primary key.
        let mut tested = 0;
        for algo in FAST_SIGNATURE_ALGORITHMS {
            if ! algo.is_supported() {
                eprintln!("{} is not supported by the cryptographic \
                           backend, not testing a v4 self-signature", algo);
                continue;
            }

            let cert = v4_cert_with_primary_key(algo)?
                .strip_secret_key_material();
            // The self-signature is cryptographically valid.
            assert_eq!(cert.with_policy(crate::NP, None)?.userids().count(),
                       1);
            let sig = cert.userids().next().unwrap()
                .self_signatures().next().unwrap();
            assert_eq!(sig.version(), 4);
            assert_eq!(sig.pk_algo(), algo);
            assert!(sig.hash_algo().digest_size()? * 8 >= 256);
            assert_eq!(validity(&cert),
                       vec![vec![RNP_ERROR_SIGNATURE_INVALID], vec![]],
                       "{}", algo);

            let ctx = ctx_with_certs(&[&cert]);
            let key = locate(ctx, &cert.fingerprint());
            assert_eq!(KeyState::of(key), KeyState::unusable(), "{}", algo);
            assert_eq!(userid_states(key), vec![(false, true)], "{}", algo);
            assert!(identifiers(ctx, "userid").is_empty(), "{}", algo);
            let r = unsafe { rnp_key_handle_destroy(key) };
            assert_eq!(r, RNP_SUCCESS);
            let r = unsafe { rnp_ffi_destroy(ctx) };
            assert_eq!(r, RNP_SUCCESS);
            tested += 1;
        }
        match backend_has_rfc9980() {
            Some(true) => assert_eq!(tested, 3),
            Some(false) => assert_eq!(tested, 0),
            None => assert!(tested == 0 || tested == 3),
        }
        Ok(())
    }

    /// Exports the keys of RFC 9980, Appendix A, and imports what has
    /// been exported.
    #[test]
    fn rfc9980_export() -> openpgp::Result<()> {
        use crate::testdata::rfc9980;

        for v in rfc9980::VECTORS {
            let tsk = Cert::from_bytes(v.tsk)?;
            assert!(tsk.is_tsk());
            let fp = v.primary.fingerprint.to_string();

            let ctx = new_ctx();
            assert_eq!(
                import_keys(ctx, v.tsk, RNP_LOAD_SAVE_PUBLIC_KEYS
                            | RNP_LOAD_SAVE_SECRET_KEYS).0,
                RNP_SUCCESS);
            let key = locate_by(ctx, "fingerprint", v.primary.fingerprint);
            assert!(! key.is_null(), "{}", v.section);

            for (armored, secret) in [(false, false), (false, true),
                                      (true, false), (true, true)]
            {
                let what = format!("{}, armored: {}, secret: {}",
                                   v.section, armored, secret);
                let flags = RNP_KEY_EXPORT_SUBKEYS
                    | if secret { RNP_KEY_EXPORT_SECRET }
                      else { RNP_KEY_EXPORT_PUBLIC }
                    | if armored { RNP_KEY_EXPORT_ARMORED } else { 0 };
                let exported = export_key(key, flags);

                if ! can_verify(v) {
                    // Sequoia does not export what it cannot verify.
                    // We cannot expect to get the certificate, but we
                    // must not get anything else, and no secret key
                    // material unless we asked for it.
                    if ! exported.is_empty() {
                        assert_eq!(parse_keyring(&exported)?.iter()
                                   .map(|c| c.fingerprint().to_hex())
                                   .collect::<Vec<_>>(),
                                   &[fp.clone()], "{}", what);
                        assert!(secret || ! has_secret_key_packets(&exported),
                                "{}", what);
                    }
                    continue;
                }

                if armored {
                    let label = if secret { "PRIVATE" } else { "PUBLIC" };
                    assert!(exported.starts_with(
                        format!("-----BEGIN PGP {} KEY BLOCK-----\r\n", label)
                            .as_bytes()), "{}", what);
                }

                let cert = Cert::from_bytes(&exported)?;
                if secret {
                    assert!(cert.is_tsk(), "{}", what);
                    assert!(cert.as_tsk() == tsk.as_tsk(), "{}", what);
                } else {
                    assert!(! has_secret_key_packets(&exported), "{}", what);
                    assert_eq!(cert, v.cert(), "{}", what);
                }

                // And back.
                let other = new_ctx();
                assert_eq!(
                    import_keys(other, &exported, RNP_LOAD_SAVE_PUBLIC_KEYS
                                | RNP_LOAD_SAVE_SECRET_KEYS),
                    (RNP_SUCCESS,
                     vec![("new".into(),
                           if secret { "new" } else { "unknown" }.into(),
                           fp.clone())]),
                    "{}", what);
                assert_eq!(key_counts(other),
                           if secret { (0, 1) } else { (1, 0) }, "{}", what);
                assert_eq!(identifiers(other, "grip"), &[v.primary.grip],
                           "{}", what);
                let r = unsafe { rnp_ffi_destroy(other) };
                assert_eq!(r, RNP_SUCCESS);
            }

            // Without the subkeys.
            if can_verify(v) {
                let exported = export_key(key, RNP_KEY_EXPORT_PUBLIC);
                let cert = Cert::from_bytes(&exported)?;
                assert_eq!(cert.fingerprint().to_hex(), fp, "{}", v.section);
                assert_eq!(cert.keys().count(), 1, "{}", v.section);
                assert_eq!(cert.userids().count(), 1, "{}", v.section);
            }

            let r = unsafe { rnp_key_handle_destroy(key) };
            assert_eq!(r, RNP_SUCCESS);
            let r = unsafe { rnp_ffi_destroy(ctx) };
            assert_eq!(r, RNP_SUCCESS);
        }
        Ok(())
    }

    /// Saves the keyrings with the keys of RFC 9980, Appendix A, and
    /// loads them again.
    ///
    /// The keyrings are written as they are, whether or not the
    /// backend supports the algorithms.
    #[test]
    fn rfc9980_save_and_load() -> openpgp::Result<()> {
        use crate::testdata::rfc9980;

        // Every other key is imported without its secret key
        // material.
        let with_secret = |i: usize| i % 2 == 0;

        let ctx = new_ctx();
        let mut expected_pub = Vec::new();
        let mut expected_sec = Vec::new();
        for (i, v) in rfc9980::VECTORS.iter().enumerate() {
            let flags = RNP_LOAD_SAVE_PUBLIC_KEYS
                | if with_secret(i) { RNP_LOAD_SAVE_SECRET_KEYS } else { 0 };
            assert_eq!(import_keys(ctx, v.tsk, flags).0, RNP_SUCCESS,
                       "{}", v.section);
            if with_secret(i) {
                expected_sec.push(Cert::from_bytes(v.tsk)?);
            } else {
                expected_pub.push(v.cert());
            }
        }
        expected_pub.sort_by_key(|c| c.fingerprint());
        expected_sec.sort_by_key(|c| c.fingerprint());
        assert_eq!(expected_pub.len(), 3);
        assert_eq!(expected_sec.len(), 4);

        let check = |ctx: *mut RnpContext|
                     -> openpgp::Result<(Vec<u8>, Vec<u8>)>
        {
            assert_eq!(key_counts(ctx), (3, 4));

            let pubring = save_keys(ctx, RNP_LOAD_SAVE_PUBLIC_KEYS);
            assert!(! has_secret_key_packets(&pubring));
            assert_eq!(parse_keyring(&pubring)?, expected_pub);

            let secring = save_keys(ctx, RNP_LOAD_SAVE_SECRET_KEYS);
            let certs = parse_keyring(&secring)?;
            assert_eq!(certs.len(), expected_sec.len());
            for (cert, expected) in certs.iter().zip(expected_sec.iter()) {
                assert!(cert.is_tsk());
                assert!(cert.as_tsk() == expected.as_tsk());
            }

            let mut grips = identifiers(ctx, "grip");
            grips.sort();
            let mut expected_grips = rfc9980::VECTORS.iter()
                .map(|v| v.primary.grip.to_string()).collect::<Vec<_>>();
            expected_grips.sort();
            assert_eq!(grips, expected_grips);

            for (i, v) in rfc9980::VECTORS.iter().enumerate() {
                for k in v.keys() {
                    let key = locate_by(ctx, "grip", k.grip);
                    assert!(! key.is_null(), "{}", v.section);
                    assert_eq!(get_fprint(key), k.fingerprint,
                               "{}", v.section);
                    assert_eq!(get_alg(key), k.name, "{}", v.section);
                    assert_eq!(have_secret(key), with_secret(i),
                               "{}", v.section);
                    let r = unsafe { rnp_key_handle_destroy(key) };
                    assert_eq!(r, RNP_SUCCESS);
                }
            }

            Ok((pubring, secring))
        };

        let (pubring, secring) = check(ctx)?;
        let r = unsafe { rnp_ffi_destroy(ctx) };
        assert_eq!(r, RNP_SUCCESS);

        // Load what we saved, twice.
        let ctx = load_keys(&pubring, &secring);
        let (pubring, secring) = check(ctx)?;
        let r = unsafe { rnp_ffi_destroy(ctx) };
        assert_eq!(r, RNP_SUCCESS);

        let ctx = load_keys(&pubring, &secring);
        check(ctx)?;
        let r = unsafe { rnp_ffi_destroy(ctx) };
        assert_eq!(r, RNP_SUCCESS);

        // Secret key material in the public keyring is not loaded.
        let ctx = load_keys(&secring, &[]);
        assert_eq!(key_counts(ctx), (4, 0));
        let pubring = save_keys(ctx, RNP_LOAD_SAVE_PUBLIC_KEYS);
        assert!(! has_secret_key_packets(&pubring));
        assert_eq!(parse_keyring(&pubring)?,
                   expected_sec.iter().cloned()
                   .map(|c| c.strip_secret_key_material())
                   .collect::<Vec<_>>());
        let r = unsafe { rnp_ffi_destroy(ctx) };
        assert_eq!(r, RNP_SUCCESS);
        Ok(())
    }

    /// Returns a v6 certificate with secret key material and a
    /// subkey using an algorithm that we do not know, and the
    /// fingerprint of that subkey.
    ///
    /// 37 is not assigned by RFC 9580 or RFC 9980.  The key material
    /// is not key material of any algorithm.
    fn cert_with_unknown_subkey(secret: bool)
                                -> openpgp::Result<(Cert, Fingerprint)>
    {
        use openpgp::Profile;
        use openpgp::cert::CertBuilder;
        use openpgp::cert::SubkeyBuilder;
        use openpgp::crypto::mpi;
        use openpgp::packet::key::{Key6, SubordinateRole};
        use openpgp::types::{KeyFlags, PublicKeyAlgorithm};

        let (cert, _) = CertBuilder::general_purpose(Some("alice"))
            .set_profile(Profile::RFC9580)?
            .generate()?;
        let n = cert.keys().count();

        let creation_time = std::time::SystemTime::now()
            - std::time::Duration::new(60, 0);
        let public = mpi::PublicKey::Unknown {
            mpis: vec![].into_boxed_slice(),
            rest: vec![0x42; 64].into_boxed_slice(),
        };
        let unknown: Key<UnspecifiedParts, SubordinateRole> = if secret {
            Key6::with_secret(
                creation_time, PublicKeyAlgorithm::Unknown(37), public,
                mpi::SecretKeyMaterial::Unknown {
                    mpis: vec![].into_boxed_slice(),
                    rest: vec![0x17; 32].into(),
                }.into())?.parts_into_unspecified().into()
        } else {
            Key6::new(creation_time, PublicKeyAlgorithm::Unknown(37), public)?
                .parts_into_unspecified().into()
        };
        let unknown_fp = unknown.fingerprint();

        let signer = cert.primary_key().key().clone()
            .parts_into_secret()?.into_keypair()?;
        let cert = SubkeyBuilder::new(
            cert.with_policy(crate::NP, None)?,
            unknown,
            KeyFlags::empty().set_transport_encryption())?
            .set_primary_key_signer(signer)
            .attach_cert()?;
        assert!(cert.is_tsk());
        assert_eq!(cert.keys().count(), n + 1);
        Ok((cert, unknown_fp))
    }

    /// Removes the signatures that are not self-signatures, like
    /// Thunderbird does.
    fn remove_non_self_signatures(key: *mut RnpKey) {
        let r = unsafe {
            rnp_key_remove_signatures(
                key, RNP_KEY_SIGNATURE_NON_SELF_SIG,
                std::ptr::null_mut(), std::ptr::null_mut())
        };
        assert_eq!(r, RNP_SUCCESS);
    }

    /// A subkey using an algorithm that we do not know survives
    /// import, export, removing signatures, and saving and loading
    /// the keyring.
    #[test]
    fn unknown_algorithm_subkey_is_kept() -> openpgp::Result<()> {
        use openpgp::cert::CertBuilder;
        use openpgp::packet::signature::SignatureBuilder;
        use openpgp::types::SignatureType;

        let (cert, unknown_fp) = cert_with_unknown_subkey(false)?;
        let n = cert.keys().count();

        // Bob certifies Alice's user ID.
        let (bob, _) = CertBuilder::general_purpose(Some("bob")).generate()?;
        let mut bob_signer = bob.primary_key().key().clone()
            .parts_into_secret()?.into_keypair()?;
        let certification =
            SignatureBuilder::new(SignatureType::GenericCertification)
            .sign_userid_binding(
                &mut bob_signer, Some(cert.primary_key().key()),
                cert.userids().next().unwrap().userid())?;
        let (certified, _) = cert.clone().insert_packets(certification)?;
        assert_eq!(certified.userids().next().unwrap()
                   .certifications().count(), 1);

        let ctx = new_ctx();
        assert_eq!(
            import_keys(ctx, &certified.as_tsk().to_vec()?,
                        RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS),
            (RNP_SUCCESS, vec![("new".into(), "new".into(),
                                cert.fingerprint().to_hex())]));

        // The keyring has what we imported.
        let secring = save_keys(ctx, RNP_LOAD_SAVE_SECRET_KEYS);
        let saved = parse_keyring(&secring)?;
        assert_eq!(saved.len(), 1);
        assert!(saved[0].as_tsk() == certified.as_tsk());

        // The subkey cannot be used, although its binding signature
        // is valid and says that it is for encryption.
        let key = locate(ctx, &unknown_fp);
        let state = KeyState::of(key);
        assert!(state.revoked);
        assert_eq!(state.expiration, 1);
        assert!(! state.sign && ! state.certify && ! state.encrypt);
        let r = unsafe { rnp_key_handle_destroy(key) };
        assert_eq!(r, RNP_SUCCESS);

        // The others can.
        let key = locate(ctx, &cert.fingerprint());
        let state = KeyState::of(key);
        assert!(! state.revoked);
        assert!(state.certify);
        assert_eq!(state.primary_uid.as_deref(), Some("alice"));
        let r = unsafe { rnp_key_handle_destroy(key) };
        assert_eq!(r, RNP_SUCCESS);

        // It is exported.
        let key = locate(ctx, &cert.fingerprint());
        let exported = Cert::from_bytes(&export_key(
            key, RNP_KEY_EXPORT_PUBLIC | RNP_KEY_EXPORT_SUBKEYS))?;
        assert_eq!(exported,
                   certified.clone().strip_secret_key_material());
        assert!(exported.keys().any(|k| k.key().fingerprint() == unknown_fp));

        // Removing the certification leaves the subkey, and its
        // binding signature, alone.
        remove_non_self_signatures(key);
        let r = unsafe { rnp_key_handle_destroy(key) };
        assert_eq!(r, RNP_SUCCESS);

        let secring = save_keys(ctx, RNP_LOAD_SAVE_SECRET_KEYS);
        let saved = parse_keyring(&secring)?;
        assert_eq!(saved.len(), 1);
        assert!(saved[0].as_tsk() == cert.as_tsk());
        assert_eq!(saved[0].keys().count(), n);
        assert_eq!(saved[0].keys().subkeys()
                   .filter(|k| k.key().fingerprint() == unknown_fp)
                   .map(|k| k.self_signatures().count())
                   .collect::<Vec<_>>(),
                   &[1]);
        let r = unsafe { rnp_ffi_destroy(ctx) };
        assert_eq!(r, RNP_SUCCESS);

        // And it is loaded again.
        let ctx = load_keys(&[], &secring);
        assert_eq!(key_counts(ctx), (0, 1));
        let key = locate(ctx, &unknown_fp);
        assert!(is_sub(key));
        assert_eq!(get_alg(key), "unknown");
        let r = unsafe { rnp_key_handle_destroy(key) };
        assert_eq!(r, RNP_SUCCESS);
        assert!(parse_keyring(&save_keys(ctx, RNP_LOAD_SAVE_SECRET_KEYS))?[0]
                .as_tsk() == cert.as_tsk());
        let r = unsafe { rnp_ffi_destroy(ctx) };
        assert_eq!(r, RNP_SUCCESS);
        Ok(())
    }

    /// A secret subkey using an algorithm that we do not know is not
    /// a key to Sequoia, but a packet that it does not understand.
    /// It stays in the secret keyring, and it is never part of a
    /// public key that we export.
    #[test]
    fn unknown_algorithm_secret_subkey_is_kept() -> openpgp::Result<()> {
        use openpgp::cert::CertBuilder;
        use openpgp::packet::Tag;

        let (cert, unknown_fp) = cert_with_unknown_subkey(true)?;
        let n = cert.keys().count();
        let tsk = cert.as_tsk().to_vec()?;

        // This is how Sequoia reads it.
        let parsed = Cert::from_bytes(&tsk)?;
        assert_eq!(parsed.keys().count(), n - 1);
        assert_eq!(parsed.unknowns().map(|u| u.unknown().tag())
                   .collect::<Vec<_>>(),
                   &[Tag::SecretSubkey]);
        let count_secret_subkeys = |data: &[u8]| {
            packet_tags(data).into_iter()
                .filter(|t| *t == Tag::SecretSubkey).count()
        };
        assert_eq!(count_secret_subkeys(&tsk), n - 1);

        let ctx = new_ctx();
        assert_eq!(
            import_keys(ctx, &tsk,
                        RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS),
            (RNP_SUCCESS, vec![("new".into(), "new".into(),
                                cert.fingerprint().to_hex())]));
        assert_eq!(key_counts(ctx), (0, 1));

        // The keys that we know are there, the other one is not a
        // key.
        let key = locate(ctx, &cert.fingerprint());
        let mut subkeys: usize = 0;
        let r = unsafe {
            rnp_key_get_subkey_count(key, &mut subkeys as *mut _)
        };
        assert_eq!(r, RNP_SUCCESS);
        assert_eq!(subkeys, n - 2);
        assert!(locate_by(ctx, "fingerprint", &unknown_fp.to_hex())
                .is_null());

        // The secret keyring has all of it.
        let check_secring = |ctx: *mut RnpContext, expected: &Cert|
                             -> openpgp::Result<()>
        {
            let secring = save_keys(ctx, RNP_LOAD_SAVE_SECRET_KEYS);
            assert_eq!(count_secret_subkeys(&secring), n - 1);
            let saved = parse_keyring(&secring)?;
            assert_eq!(saved.len(), 1);
            assert!(saved[0].as_tsk() == expected.as_tsk());
            assert_eq!(saved[0].unknowns().count(), 1);
            Ok(())
        };
        check_secring(ctx, &parsed)?;

        // A public key that we export has no secret key material.
        for flags in [RNP_KEY_EXPORT_PUBLIC | RNP_KEY_EXPORT_SUBKEYS,
                      RNP_KEY_EXPORT_PUBLIC | RNP_KEY_EXPORT_SUBKEYS
                      | RNP_KEY_EXPORT_ARMORED]
        {
            let exported = Cert::from_bytes(&export_key(key, flags))?;
            assert!(! exported.is_tsk());
            assert!(! has_secret_key_packets(&exported.to_vec()?));
            assert_eq!(exported.keys().count(), n - 1);
            assert_eq!(exported.unknowns().count(), 0);
        }

        // Removing signatures does not remove it.
        remove_non_self_signatures(key);
        check_secring(ctx, &parsed)?;

        // A signature that someone else made, and that follows the
        // packet that we do not understand, is kept with it, unless
        // we are asked to remove such signatures.
        let (bob, _) = CertBuilder::general_purpose(Some("bob")).generate()?;
        let mut with_sig = parsed.as_tsk().to_vec()?;
        Packet::from(bob.userids().next().unwrap()
                     .self_signatures().next().unwrap().clone())
            .serialize(&mut with_sig)?;
        let with_sig = Cert::from_bytes(&with_sig)?;
        assert_eq!(with_sig.unknowns().next().unwrap()
                   .certifications().count(), 1);
        assert_eq!(
            import_keys(ctx, &with_sig.as_tsk().to_vec()?,
                        RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS),
            (RNP_SUCCESS, vec![("updated".into(), "updated".into(),
                                cert.fingerprint().to_hex())]));
        check_secring(ctx, &with_sig)?;

        let r = unsafe {
            rnp_key_remove_signatures(
                key, 0, std::ptr::null_mut(), std::ptr::null_mut())
        };
        assert_eq!(r, RNP_SUCCESS);
        check_secring(ctx, &with_sig)?;

        remove_non_self_signatures(key);
        check_secring(ctx, &parsed)?;

        let r = unsafe { rnp_key_handle_destroy(key) };
        assert_eq!(r, RNP_SUCCESS);

        // And it is loaded again.
        let secring = save_keys(ctx, RNP_LOAD_SAVE_SECRET_KEYS);
        let r = unsafe { rnp_ffi_destroy(ctx) };
        assert_eq!(r, RNP_SUCCESS);

        let ctx = load_keys(&[], &secring);
        assert_eq!(key_counts(ctx), (0, 1));
        check_secring(ctx, &parsed)?;
        let r = unsafe { rnp_ffi_destroy(ctx) };
        assert_eq!(r, RNP_SUCCESS);
        Ok(())
    }

    /// Returns the cert that `cert_with_unknown_subkey` returns,
    /// without the subkey using an algorithm that we do not know and
    /// without secret key material.
    ///
    /// This is what must be in the public keyring.
    fn without_unknown_subkey(cert: &Cert, unknown_fp: &Fingerprint)
                              -> Cert
    {
        let public = cert.clone()
            .retain_subkeys(|sk| &sk.key().fingerprint() != unknown_fp)
            .strip_secret_key_material();
        assert_eq!(public.keys().count(), cert.keys().count() - 1);
        assert_eq!(public.unknowns().count(), 0);
        public
    }

    /// Checks that the public keyring has the cert without the
    /// secret subkey using an algorithm that we do not know, and
    /// that the secret keyring is empty.
    fn check_public_only(ctx: *mut RnpContext, expected: &Cert)
                         -> openpgp::Result<()>
    {
        use openpgp::packet::Tag;

        assert_eq!(key_counts(ctx), (1, 0));
        let pubring = save_keys(ctx, RNP_LOAD_SAVE_PUBLIC_KEYS);
        assert!(! has_secret_key_packets(&pubring));
        assert_eq!(parse_keyring(&pubring)?, &[expected.clone()]);
        assert_eq!(packet_tags(&pubring), packet_tags(&expected.to_vec()?));
        assert_eq!(packet_tags(&save_keys(ctx, RNP_LOAD_SAVE_SECRET_KEYS)),
                   &[Tag::Marker]);

        // And it stays like that when the keyring is loaded again.
        let ctx = load_keys(&pubring, &[]);
        assert_eq!(key_counts(ctx), (1, 0));
        assert_eq!(save_keys(ctx, RNP_LOAD_SAVE_PUBLIC_KEYS), pubring);
        let r = unsafe { rnp_ffi_destroy(ctx) };
        assert_eq!(r, RNP_SUCCESS);
        Ok(())
    }

    /// A secret subkey using an algorithm that we do not know does
    /// not end up in the public keyring when the cert loses its
    /// secret key material: if it is imported as public key, if its
    /// secret key is removed, or if it is loaded as public keyring.
    #[test]
    fn unknown_algorithm_secret_subkey_not_in_public_keyring()
                                                    -> openpgp::Result<()>
    {
        use openpgp::packet::Tag;

        let (cert, unknown_fp) = cert_with_unknown_subkey(true)?;
        let expected = without_unknown_subkey(&cert, &unknown_fp);
        let tsk = cert.as_tsk().to_vec()?;
        let parsed = Cert::from_bytes(&tsk)?;
        assert_eq!(parsed.unknowns().map(|u| u.unknown().tag())
                   .collect::<Vec<_>>(),
                   &[Tag::SecretSubkey]);

        // Imported as public key.
        let ctx = new_ctx();
        assert_eq!(
            import_keys(ctx, &tsk, RNP_LOAD_SAVE_PUBLIC_KEYS),
            (RNP_SUCCESS, vec![("new".into(), "unknown".into(),
                                cert.fingerprint().to_hex())]));
        check_public_only(ctx, &expected)?;
        let r = unsafe { rnp_ffi_destroy(ctx) };
        assert_eq!(r, RNP_SUCCESS);

        // Imported as secret key, and then only the secret key is
        // removed.
        let ctx = new_ctx();
        assert_eq!(
            import_keys(ctx, &tsk,
                        RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS),
            (RNP_SUCCESS, vec![("new".into(), "new".into(),
                                cert.fingerprint().to_hex())]));
        assert_eq!(key_counts(ctx), (0, 1));
        let key = locate(ctx, &cert.fingerprint());
        let r = unsafe {
            rnp_key_remove(key, RNP_KEY_REMOVE_SECRET | RNP_KEY_REMOVE_SUBKEYS)
        };
        assert_eq!(r, RNP_SUCCESS);
        let r = unsafe { rnp_key_handle_destroy(key) };
        assert_eq!(r, RNP_SUCCESS);
        check_public_only(ctx, &expected)?;
        let r = unsafe { rnp_ffi_destroy(ctx) };
        assert_eq!(r, RNP_SUCCESS);

        // A secret keyring loaded as public keyring.
        let ctx = load_keys(&tsk, &[]);
        check_public_only(ctx, &expected)?;
        let r = unsafe { rnp_ffi_destroy(ctx) };
        assert_eq!(r, RNP_SUCCESS);

        // A public keyring that already has the packet, as an
        // earlier version wrote it, loses it.
        let mut old_pubring = Vec::new();
        parsed.clone().strip_secret_key_material().serialize(&mut old_pubring)?;
        assert!(has_secret_key_packets(&old_pubring));
        let ctx = load_keys(&old_pubring, &[]);
        check_public_only(ctx, &expected)?;
        let r = unsafe { rnp_ffi_destroy(ctx) };
        assert_eq!(r, RNP_SUCCESS);

        // The same cert, imported as secret key: none of the keys
        // that we know has secret key material, so it is a public
        // key.
        let ctx = new_ctx();
        assert_eq!(
            import_keys(ctx, &old_pubring,
                        RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS),
            (RNP_SUCCESS, vec![("new".into(), "unknown".into(),
                                cert.fingerprint().to_hex())]));
        check_public_only(ctx, &expected)?;
        let r = unsafe { rnp_ffi_destroy(ctx) };
        assert_eq!(r, RNP_SUCCESS);
        Ok(())
    }

    /// If the secret key material of the last subkey that we know
    /// and that has secret key material is removed, a secret subkey
    /// using an algorithm that we do not know does not end up in the
    /// public keyring.  As long as a key that we know has secret key
    /// material, it stays in the secret keyring.
    #[test]
    fn unknown_algorithm_secret_subkey_removed_with_last_subkey()
                                                    -> openpgp::Result<()>
    {
        let (cert, unknown_fp) = cert_with_unknown_subkey(true)?;
        let expected = without_unknown_subkey(&cert, &unknown_fp);
        let subkeys = expected.keys().subkeys()
            .map(|k| k.key().fingerprint())
            .collect::<Vec<_>>();
        assert_eq!(subkeys.len(), 2);

        // Only the subkeys have secret key material, the primary key
        // does not.
        let mut tsk = Vec::new();
        Cert::from_bytes(&cert.as_tsk().to_vec()?)?.as_tsk()
            .set_filter(|k| k.fingerprint() != cert.fingerprint())
            .serialize(&mut tsk)?;
        assert_eq!(packet_tags(&tsk)[0], openpgp::packet::Tag::PublicKey);

        let ctx = new_ctx();
        assert_eq!(
            import_keys(ctx, &tsk,
                        RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS),
            (RNP_SUCCESS, vec![("new".into(), "new".into(),
                                cert.fingerprint().to_hex())]));
        assert_eq!(key_counts(ctx), (0, 1));

        let key = locate(ctx, &subkeys[0]);
        let r = unsafe { rnp_key_remove(key, RNP_KEY_REMOVE_SECRET) };
        assert_eq!(r, RNP_SUCCESS);
        let r = unsafe { rnp_key_handle_destroy(key) };
        assert_eq!(r, RNP_SUCCESS);

        // The other subkey still has secret key material, so it is
        // all in the secret keyring.
        assert_eq!(key_counts(ctx), (0, 1));
        assert!(! has_secret_key_packets(
            &save_keys(ctx, RNP_LOAD_SAVE_PUBLIC_KEYS)));
        let secring = save_keys(ctx, RNP_LOAD_SAVE_SECRET_KEYS);
        let saved = parse_keyring(&secring)?;
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0].unknowns().count(), 1);
        assert_eq!(saved[0].keys().secret().map(|k| k.key().fingerprint())
                   .collect::<Vec<_>>(),
                   &subkeys[1..]);

        let key = locate(ctx, &subkeys[1]);
        let r = unsafe { rnp_key_remove(key, RNP_KEY_REMOVE_SECRET) };
        assert_eq!(r, RNP_SUCCESS);
        let r = unsafe { rnp_key_handle_destroy(key) };
        assert_eq!(r, RNP_SUCCESS);
        check_public_only(ctx, &expected)?;
        let r = unsafe { rnp_ffi_destroy(ctx) };
        assert_eq!(r, RNP_SUCCESS);
        Ok(())
    }

    /// `utils::strip_secret_key_material` strips what
    /// `Cert::strip_secret_key_material` strips, and in addition the
    /// secret key packets that Sequoia does not understand with their
    /// signatures.  Other components that Sequoia does not
    /// understand are kept with their signatures.
    #[test]
    fn strip_secret_key_material_and_unknown_components()
                                                    -> openpgp::Result<()>
    {
        use openpgp::packet::{Tag, Unknown};

        // Without unknown components, it is the same.
        let (plain, _) = openpgp::cert::CertBuilder::general_purpose(
            Some("carol")).generate()?;
        assert_eq!(crate::utils::strip_secret_key_material(plain.clone())?,
                   plain.clone().strip_secret_key_material());
        assert!(! crate::utils::has_unknown_secret_keys(&plain));

        let (cert, unknown_fp) = cert_with_unknown_subkey(true)?;
        let expected = without_unknown_subkey(&cert, &unknown_fp);

        // A packet with a private tag, and a signature that follows
        // it.
        let (bob, _) = openpgp::cert::CertBuilder::general_purpose(
            Some("bob")).generate()?;
        let bob_sig = Packet::from(bob.userids().next().unwrap()
                                   .self_signatures().next().unwrap().clone());
        let mut private = Unknown::new(Tag::Private(61),
                                       anyhow::anyhow!("private"));
        private.set_body(vec![1, 2, 3]);
        let private = Packet::from(private);

        let mut data = cert.as_tsk().to_vec()?;
        private.serialize(&mut data)?;
        bob_sig.serialize(&mut data)?;
        let parsed = Cert::from_bytes(&data)?;
        assert_eq!(parsed.unknowns().map(|u| u.unknown().tag())
                   .collect::<Vec<_>>().len(), 2);
        assert!(crate::utils::has_unknown_secret_keys(&parsed));

        let stripped = crate::utils::strip_secret_key_material(parsed)?;
        assert!(! stripped.is_tsk());
        assert!(! crate::utils::has_unknown_secret_keys(&stripped));
        assert!(! has_secret_key_packets(&stripped.to_vec()?));
        assert_eq!(stripped.unknowns().map(|u| u.unknown().tag())
                   .collect::<Vec<_>>(),
                   &[Tag::Private(61)]);
        assert_eq!(stripped.unknowns().next().unwrap()
                   .certifications().count(), 1);

        // Apart from that, it is what we expect.
        let mut expected_data = expected.to_vec()?;
        private.serialize(&mut expected_data)?;
        bob_sig.serialize(&mut expected_data)?;
        assert_eq!(stripped, Cert::from_bytes(&expected_data)?);
        Ok(())
    }

    /// Pretends to sign with an algorithm that we do not know.
    ///
    /// What it returns is not a signature of any algorithm, and
    /// nothing can verify it.
    struct UnknownAlgorithmSigner(Key<PublicParts, UnspecifiedRole>);

    impl openpgp::crypto::Signer for UnknownAlgorithmSigner {
        fn public(&self) -> &Key<PublicParts, UnspecifiedRole> {
            &self.0
        }

        fn sign(&mut self, _: HashAlgorithm, _: &[u8])
                -> openpgp::Result<openpgp::crypto::mpi::Signature>
        {
            Ok(openpgp::crypto::mpi::Signature::Unknown {
                mpis: vec![].into_boxed_slice(),
                rest: vec![0x55; 64].into_boxed_slice(),
            })
        }
    }

    /// A certificate with a primary key using an algorithm that we do
    /// not know cannot be used, and Thunderbird does not see it.  It
    /// does not get in the way of the other certificates, and it
    /// stays in the keyring.
    #[test]
    fn unknown_algorithm_primary_key_is_kept() -> openpgp::Result<()> {
        use openpgp::Profile;
        use openpgp::cert::CertBuilder;
        use openpgp::crypto::mpi;
        use openpgp::packet::UserID;
        use openpgp::packet::key::{Key6, PrimaryRole};
        use openpgp::packet::signature::SignatureBuilder;
        use openpgp::types::{KeyFlags, PublicKeyAlgorithm, SignatureType};

        // 37 is not assigned by RFC 9580 or RFC 9980.
        let primary: Key<PublicParts, PrimaryRole> =
            Key6::new(std::time::SystemTime::now()
                      - std::time::Duration::new(60, 0),
                      PublicKeyAlgorithm::Unknown(37),
                      mpi::PublicKey::Unknown {
                          mpis: vec![].into_boxed_slice(),
                          rest: vec![0x99; 48].into_boxed_slice(),
                      })?.into();
        let mut signer =
            UnknownAlgorithmSigner(primary.clone().role_into_unspecified());
        let userid = UserID::from("future <future@example.org>");
        let direct = SignatureBuilder::new(SignatureType::DirectKey)
            .set_key_flags(KeyFlags::empty().set_certification())?
            .sign_direct_key(&mut signer, Some(&primary))?;
        let binding =
            SignatureBuilder::new(SignatureType::PositiveCertification)
            .sign_userid_binding(&mut signer, Some(&primary), &userid)?;
        let future = Cert::from_packets(
            vec![Packet::from(primary), direct.into(),
                 userid.into(), binding.into()].into_iter())?;
        assert_eq!(future.userids().count(), 1);
        assert_eq!(future.bad_signatures().count(), 2);

        let (v4, _) = CertBuilder::general_purpose(Some("v4"))
            .set_profile(Profile::RFC4880)?
            .generate()?;
        let (v6, _) = CertBuilder::general_purpose(Some("v6"))
            .set_profile(Profile::RFC9580)?
            .generate()?;
        let v4 = v4.strip_secret_key_material();
        let v6 = v6.strip_secret_key_material();

        // One keyring, the certificate that we do not understand in
        // the middle.
        let mut keyring = v4.to_vec()?;
        keyring.extend_from_slice(&future.to_vec()?);
        keyring.extend_from_slice(&v6.to_vec()?);

        let mut expected = vec![v4.clone(), future.clone(), v6.clone()];
        expected.sort_by_key(|c| c.fingerprint());

        let ctx = new_ctx();
        assert_eq!(
            import_keys(ctx, &keyring, RNP_LOAD_SAVE_PUBLIC_KEYS),
            (RNP_SUCCESS,
             [&v4, &future, &v6].iter().map(|c| {
                 ("new".into(), "unknown".into(), c.fingerprint().to_hex())
             }).collect()));

        let check = |ctx: *mut RnpContext| -> openpgp::Result<Vec<u8>> {
            assert_eq!(key_counts(ctx), (3, 0));

            // Thunderbird enumerates the keys by keygrip, and there
            // is none for a key that we do not understand.
            assert_eq!(identifiers(ctx, "grip").len(), 2);
            assert_eq!(identifiers(ctx, "fingerprint").len(), 3);

            let key = locate(ctx, &future.fingerprint());
            assert_eq!(get_alg(key), "unknown");
            assert_eq!(get_bits(key), Err(RNP_ERROR_NO_SUITABLE_KEY));
            assert_eq!(get_string(|s| unsafe { rnp_key_get_grip(key, s) }),
                       Err(RNP_ERROR_GENERIC));
            assert!(! have_secret(key));
            assert_eq!(KeyState::of(key), KeyState::unusable());
            let r = unsafe { rnp_key_handle_destroy(key) };
            assert_eq!(r, RNP_SUCCESS);

            // The others are as usable as they are without it.
            for cert in [&v4, &v6] {
                let key = locate(ctx, &cert.fingerprint());
                let state = KeyState::of(key);
                assert!(! state.revoked);
                assert!(state.certify);
                assert!(state.valid_till > 0);
                assert_eq!(state.primary_uid.as_deref(),
                           Some(if cert == &v4 { "v4" } else { "v6" }));
                let r = unsafe { rnp_key_handle_destroy(key) };
                assert_eq!(r, RNP_SUCCESS);
            }

            // It is saved as it is.
            let pubring = save_keys(ctx, RNP_LOAD_SAVE_PUBLIC_KEYS);
            assert_eq!(parse_keyring(&pubring)?, expected);
            Ok(pubring)
        };

        let pubring = check(ctx)?;

        // Removing signatures does not remove what we cannot verify.
        let key = locate(ctx, &future.fingerprint());
        remove_non_self_signatures(key);
        let r = unsafe { rnp_key_handle_destroy(key) };
        assert_eq!(r, RNP_SUCCESS);
        check(ctx)?;

        let r = unsafe { rnp_ffi_destroy(ctx) };
        assert_eq!(r, RNP_SUCCESS);

        // And it is loaded again.
        let ctx = load_keys(&pubring, &[]);
        check(ctx)?;
        let r = unsafe { rnp_ffi_destroy(ctx) };
        assert_eq!(r, RNP_SUCCESS);
        Ok(())
    }

    const RNP_ERROR_KEY_NOT_FOUND: u32 =
        crate::error::RNP_ERROR_KEY_NOT_FOUND.as_u32();

    /// Returns what rnp_op_encrypt_add_recipient says about the key.
    fn add_recipient(ctx: *mut RnpContext, key: *mut RnpKey) -> RnpResult {
        use crate::op_encrypt::*;

        let message = b"Hello";
        let mut input: *mut RnpInput = std::ptr::null_mut();
        let r = unsafe {
            rnp_input_from_memory(
                &mut input as *mut *mut _,
                message.as_ptr(), message.len(), false)
        };
        assert_eq!(r, RNP_SUCCESS);
        let output = output_to_memory();

        let mut op: *mut RnpOpEncrypt = std::ptr::null_mut();
        let r = unsafe {
            rnp_op_encrypt_create(&mut op as *mut *mut _, ctx, input, output)
        };
        assert_eq!(r, RNP_SUCCESS);

        let result = unsafe { rnp_op_encrypt_add_recipient(op, key) };

        let r = unsafe { rnp_op_encrypt_destroy(op) };
        assert_eq!(r, RNP_SUCCESS);
        let r = unsafe { rnp_input_destroy(input) };
        assert_eq!(r, RNP_SUCCESS);
        let r = unsafe { rnp_output_destroy(output) };
        assert_eq!(r, RNP_SUCCESS);
        result
    }

    /// Returns the version of the key packet.
    fn get_version(key: *mut RnpKey) -> u32 {
        let mut version: u32 = 0;
        let r = unsafe { rnp_key_get_version(key, &mut version as *mut _) };
        assert_eq!(r, RNP_SUCCESS);
        version
    }

    /// RFC 9980, Section 3.5: the algorithms of RFC 9980 are to be
    /// used only in v6 keys, except for ML-KEM-768+X25519, which is
    /// also allowed in v4 encryption subkeys.
    ///
    /// A v4 subkey using one of the other algorithms is kept, it is
    /// listed, and it is reported as unusable, although its binding
    /// signature is valid.  The rest of the certificate is not
    /// affected.
    ///
    /// The subkeys in this test are not keys, so this test does the
    /// same with every cryptographic backend, with one exception that
    /// is marked.
    #[test]
    fn rfc9980_key_version_binding_subkeys() -> openpgp::Result<()> {
        use openpgp::types::PublicKeyAlgorithm;
        use crate::testdata::key_version_binding::*;

        for version in [4, 6] {
            for algo in ALGORITHMS {
                let (cert, fp) = cert_with_subkey(version, algo)?;
                let allowed = version == 6
                    || algo == PublicKeyAlgorithm::MLKEM768_X25519;

                let ctx = new_ctx();
                assert_eq!(
                    import_keys(ctx, &cert.to_vec()?,
                                RNP_LOAD_SAVE_PUBLIC_KEYS),
                    (RNP_SUCCESS,
                     vec![("new".into(), "unknown".into(),
                           cert.fingerprint().to_hex())]),
                    "v{} {}", version, algo);
                assert_eq!(key_counts(ctx), (1, 0));

                // The subkey is there.
                let key = locate(ctx, &fp);
                assert!(is_sub(key));
                assert_eq!(get_version(key), version as u32);

                // rnp_key_valid_till64 does not ask the policy, see
                // there.  The binding signature is valid, so the
                // result is not 0.  Whether the key can be used is a
                // question to the policy.
                let state = KeyState::of(key);
                assert!(state.valid_till > 0, "v{} {}", version, algo);
                assert_eq!(state.primary_uid.as_deref(), Some(USERID));
                assert!(! state.sign && ! state.certify);
                if allowed {
                    assert!(! state.revoked, "v{} {}", version, algo);
                    assert_ne!(state.expiration, 1, "v{} {}", version, algo);
                    assert_eq!(state.encrypt, is_kem(algo),
                               "v{} {}", version, algo);
                } else {
                    // This is how we report a key that the policy
                    // rejects.
                    assert!(state.revoked, "v{} {}", version, algo);
                    assert_eq!(state.expiration, 1, "v{} {}", version, algo);
                    assert!(! state.encrypt, "v{} {}", version, algo);
                }
                let r = unsafe { rnp_key_handle_destroy(key) };
                assert_eq!(r, RNP_SUCCESS);

                // The primary key is usable either way.
                let key = locate(ctx, &cert.fingerprint());
                let state = KeyState::of(key);
                assert!(! state.revoked, "v{} {}", version, algo);
                assert_ne!(state.expiration, 1, "v{} {}", version, algo);
                assert!(state.valid_till > 0, "v{} {}", version, algo);
                assert!(state.certify, "v{} {}", version, algo);
                assert_eq!(state.primary_uid.as_deref(), Some(USERID));

                // The subkey is the only key of the certificate that
                // is for encryption, if it is.  We encrypt to it if
                // the policy accepts it, and, this is the exception,
                // if the cryptographic backend supports the
                // algorithm.
                assert_eq!(
                    add_recipient(ctx, key),
                    if allowed && is_kem(algo) && algo.is_supported() {
                        RNP_SUCCESS
                    } else {
                        RNP_ERROR_KEY_NOT_FOUND
                    },
                    "v{} {}", version, algo);
                let r = unsafe { rnp_key_handle_destroy(key) };
                assert_eq!(r, RNP_SUCCESS);

                // The certificate is saved as it is, and it is loaded
                // again.
                let pubring = save_keys(ctx, RNP_LOAD_SAVE_PUBLIC_KEYS);
                assert_eq!(parse_keyring(&pubring)?, vec![cert.clone()]);
                let r = unsafe { rnp_ffi_destroy(ctx) };
                assert_eq!(r, RNP_SUCCESS);

                let ctx = load_keys(&pubring, &[]);
                assert_eq!(key_counts(ctx), (1, 0));
                let key = locate(ctx, &fp);
                assert_eq!(KeyState::of(key).revoked, ! allowed,
                           "v{} {}", version, algo);
                let r = unsafe { rnp_key_handle_destroy(key) };
                assert_eq!(r, RNP_SUCCESS);
                let r = unsafe { rnp_ffi_destroy(ctx) };
                assert_eq!(r, RNP_SUCCESS);
            }
        }
        Ok(())
    }

    /// RFC 9980, Section 3.5: no algorithm of RFC 9980 is allowed in
    /// a v4 primary key.
    ///
    /// If the cryptographic backend supports the algorithms, a v4
    /// certificate with such a primary key and valid self-signatures
    /// can be made.  It is kept, it is listed, and it is reported as
    /// unusable.
    ///
    /// Without valid self-signatures, which is all that we can make
    /// with the other backends, and all that there can be for the
    /// ML-KEM composites, such a certificate is not valid in the
    /// first place.  That is tested with every backend.
    #[test]
    fn rfc9980_key_version_binding_primary_keys() -> openpgp::Result<()> {
        use crate::testdata::key_version_binding::*;

        for algo in ALGORITHMS {
            // No self-signature.
            let cert = v4_primary_key_without_signature(algo)?;
            let ctx = new_ctx();
            assert_eq!(
                import_keys(ctx, &cert.to_vec()?, RNP_LOAD_SAVE_PUBLIC_KEYS),
                (RNP_SUCCESS,
                 vec![("new".into(), "unknown".into(),
                       cert.fingerprint().to_hex())]),
                "{}", algo);
            let key = locate(ctx, &cert.fingerprint());
            assert_eq!(get_version(key), 4);
            assert_eq!(KeyState::of(key), KeyState::unusable(), "{}", algo);
            assert_eq!(add_recipient(ctx, key), RNP_ERROR_KEY_NOT_FOUND,
                       "{}", algo);
            let r = unsafe { rnp_key_handle_destroy(key) };
            assert_eq!(r, RNP_SUCCESS);
            assert_eq!(
                parse_keyring(&save_keys(ctx, RNP_LOAD_SAVE_PUBLIC_KEYS))?,
                vec![cert]);
            let r = unsafe { rnp_ffi_destroy(ctx) };
            assert_eq!(r, RNP_SUCCESS);

            // A valid self-signature.
            if ! FAST_SIGNATURE_ALGORITHMS.contains(&algo) {
                // The ML-KEM composites cannot make signatures, and
                // two of the SLH-DSA variants are too slow.
                continue;
            }
            if ! algo.is_supported() {
                assert!(v4_cert_with_primary_key(algo).is_err());
                eprintln!("{} is not supported by the cryptographic \
                           backend, not testing a valid v4 certificate",
                          algo);
                continue;
            }

            let cert = v4_cert_with_primary_key(algo)?;
            let fp = cert.fingerprint();
            let ctx = new_ctx();
            assert_eq!(
                import_keys(ctx, &cert.as_tsk().to_vec()?,
                            RNP_LOAD_SAVE_PUBLIC_KEYS
                            | RNP_LOAD_SAVE_SECRET_KEYS),
                (RNP_SUCCESS,
                 vec![("new".into(), "new".into(), fp.to_hex())]),
                "{}", algo);
            assert_eq!(key_counts(ctx), (0, 1));

            let key = locate(ctx, &fp);
            assert!(! is_sub(key));
            assert_eq!(get_version(key), 4);
            assert!(have_secret(key));
            // The policy rejects the key.  And a v4 key makes v4
            // signatures, which the policy and the relaxed policy
            // reject (RFC 9980, Sections 5.3.1 and 6.2.1), so the
            // certificate has no self-signature that we accept: we
            // report it like a certificate whose self-signature we
            // cannot verify.
            assert_eq!(KeyState::of(key), KeyState::unusable(), "{}", algo);
            let r = unsafe { rnp_key_handle_destroy(key) };
            assert_eq!(r, RNP_SUCCESS);

            // It is saved as it is, and it is loaded again.
            let secring = save_keys(ctx, RNP_LOAD_SAVE_SECRET_KEYS);
            let saved = parse_keyring(&secring)?;
            assert_eq!(saved.len(), 1);
            assert!(saved[0].as_tsk() == cert.as_tsk());
            let r = unsafe { rnp_ffi_destroy(ctx) };
            assert_eq!(r, RNP_SUCCESS);

            let ctx = load_keys(&[], &secring);
            assert_eq!(key_counts(ctx), (0, 1));
            let key = locate(ctx, &fp);
            let state = KeyState::of(key);
            assert!(state.revoked, "{}", algo);
            assert!(! state.sign && ! state.certify, "{}", algo);
            let r = unsafe { rnp_key_handle_destroy(key) };
            assert_eq!(r, RNP_SUCCESS);
            let r = unsafe { rnp_ffi_destroy(ctx) };
            assert_eq!(r, RNP_SUCCESS);
        }
        Ok(())
    }

    /// RFC 9980, Section 7.2: a subkey binding signature over a key
    /// using one of the algorithms of RFC 9980 that is made with MD5,
    /// SHA-1 or RIPEMD-160 must be treated as invalid.
    ///
    /// We have no rule of our own for this.  For v4 signatures, the
    /// standard policy rejects these hash algorithms in binding
    /// signatures, also in signatures that are older than its
    /// cutoffs.  A v6 signature cannot use them at all: RFC 9580,
    /// Table 23 defines no salt size for them, and Section 5.2.3
    /// requires one.  This test shows, for the encryption subkeys of
    /// RFC 9980 in v4 and v6 certificates:
    ///
    ///   - a v4 binding signature made with one of them leaves the
    ///     subkey unusable at the interface,
    ///   - Sequoia refuses to make such a v6 binding signature, and a
    ///     v6 binding signature whose hash algorithm octet is changed
    ///     to one of them leaves the subkey unusable, too,
    ///   - the same subkeys with a SHA2-256 binding signature are
    ///     usable.
    ///
    /// The signing subkeys of RFC 9980 are v6 keys (Section 3.5), so
    /// for them only the v6 case applies.
    ///
    /// The subkeys are not keys, see `dummy_public_key`, so this test
    /// does the same with every cryptographic backend, except that we
    /// encrypt only to keys whose algorithm the backend supports, and
    /// that a v4 binding signature can only be made with a hash
    /// algorithm that the backend supports.
    #[test]
    fn rfc9980_subkey_binding_hash() -> openpgp::Result<()> {
        use openpgp::cert::{CertBuilder, CipherSuite};
        use openpgp::packet::key::{Key4, Key6, SubordinateRole};
        use openpgp::Profile;
        use openpgp::types::KeyFlags;
        use crate::testdata::key_version_binding::dummy_public_key;

        // 2020-09-13.  The cutoffs of the standard policy for SHA-1
        // and RIPEMD-160 in binding signatures are later.
        let then = UNIX_EPOCH + Duration::new(1_600_000_000, 0);
        let now = SystemTime::now() - Duration::new(60, 0);

        // Returns a Signature packet with the given body.
        fn signature_packet(body: &[u8]) -> Vec<u8> {
            // A new format packet header with a five-octet length
            // (RFC 9580, Sections 4.2.1 and 4.2.1.3).
            let mut packet = vec![0xc0 | 2, 0xff];
            packet.extend_from_slice(&(body.len() as u32).to_be_bytes());
            packet.extend_from_slice(body);
            packet
        }

        // Imports the certificate, the subkey and its binding
        // signature, and checks what the interface reports.
        let check = |cert: &Cert, subkey: &Key<PublicParts, _>,
                     binding: &[u8], good: bool, what: &str|
                     -> openpgp::Result<()>
        {
            let mut data = cert.to_vec()?;
            data.extend_from_slice(&Packet::from(subkey.clone()).to_vec()?);
            data.extend_from_slice(binding);

            let ctx = new_ctx();
            assert_eq!(
                import_keys(ctx, &data, RNP_LOAD_SAVE_PUBLIC_KEYS),
                (RNP_SUCCESS,
                 vec![("new".into(), "unknown".into(),
                       cert.fingerprint().to_hex())]),
                "{}", what);
            assert_eq!(key_counts(ctx), (1, 0), "{}", what);

            // The subkey is there, and it is listed.
            let key = locate(ctx, &subkey.fingerprint());
            assert!(is_sub(key), "{}", what);
            assert_eq!(get_version(key), subkey.version() as u32,
                       "{}", what);
            let state = KeyState::of(key);
            assert!(! state.sign && ! state.certify, "{}", what);
            assert_eq!(state.encrypt, good, "{}", what);
            let r = unsafe { rnp_key_handle_destroy(key) };
            assert_eq!(r, RNP_SUCCESS);

            // The primary key is usable either way, and the subkey
            // is its only key for encryption.
            let key = locate(ctx, &cert.fingerprint());
            let state = KeyState::of(key);
            assert!(! state.revoked, "{}", what);
            assert!(state.certify, "{}", what);
            assert!(! state.encrypt, "{}", what);
            assert_eq!(
                add_recipient(ctx, key),
                if good && subkey.pk_algo().is_supported() {
                    RNP_SUCCESS
                } else {
                    RNP_ERROR_KEY_NOT_FOUND
                },
                "{}", what);
            let r = unsafe { rnp_key_handle_destroy(key) };
            assert_eq!(r, RNP_SUCCESS);
            let r = unsafe { rnp_ffi_destroy(ctx) };
            assert_eq!(r, RNP_SUCCESS);
            Ok(())
        };

        #[allow(deprecated)]
        let weak = [HashAlgorithm::MD5, HashAlgorithm::SHA1,
                    HashAlgorithm::RipeMD];

        let mut tested = 0;
        for version in [4, 6] {
            let (tsk, _) = CertBuilder::new()
                .set_profile(if version == 4 {
                    Profile::RFC4880
                } else {
                    Profile::RFC9580
                })?
                .set_cipher_suite(CipherSuite::Cv25519)
                .set_creation_time(then)
                .add_userid("alice")
                .generate()?;
            assert_eq!(tsk.primary_key().key().version(), version);
            assert_eq!(tsk.keys().count(), 1);
            let cert = tsk.clone().strip_secret_key_material();
            let mut signer = tsk.primary_key().key().clone()
                .parts_into_secret()?.into_keypair()?;

            // RFC 9980, Section 3.5: ML-KEM-1024+X448 is not allowed
            // in v4 keys at all.
            let algos: &[PublicKeyAlgorithm] = if version == 4 {
                &[PublicKeyAlgorithm::MLKEM768_X25519]
            } else {
                &[PublicKeyAlgorithm::MLKEM768_X25519,
                  PublicKeyAlgorithm::MLKEM1024_X448]
            };

            for &algo in algos {
                let subkey: Key<PublicParts, SubordinateRole> =
                    if version == 4 {
                        Key4::new(then, algo, dummy_public_key(algo))?.into()
                    } else {
                        Key6::new(then, algo, dummy_public_key(algo))?.into()
                    };

                for t in [then + Duration::new(DAY as u64, 0), now] {
                    let when = if t == now { "now" } else { "2020-09-14" };
                    let mut binding = |hash| {
                        SignatureBuilder::new(SignatureType::SubkeyBinding)
                            .set_signature_creation_time(t)?
                            .set_hash_algo(hash)
                            .set_key_flags(KeyFlags::empty()
                                           .set_transport_encryption()
                                           .set_storage_encryption())?
                            .sign_subkey_binding(&mut signer, None, &subkey)
                    };

                    // SHA2-256 is good.
                    let what = format!("v{} {}, binding signature with \
                                        SHA256 made {}",
                                       version, algo, when);
                    let good = binding(HashAlgorithm::SHA256)?;
                    assert_eq!(good.version(), version, "{}", what);
                    // The body, without the packet header.
                    let good_body =
                        openpgp::serialize::MarshalInto::to_vec(&good)?;
                    check(&cert, &subkey,
                          &Packet::from(good).to_vec()?, true, &what)?;

                    for hash in weak {
                        let what = format!("v{} {}, binding signature \
                                            with {} made {}",
                                           version, algo, hash, when);
                        let packet = match binding(hash) {
                            Ok(sig) if version == 4 => {
                                assert_eq!(sig.version(), 4, "{}", what);
                                assert_eq!(sig.hash_algo(), hash,
                                           "{}", what);
                                Packet::from(sig).to_vec()?
                            }
                            Ok(_) =>
                                panic!("{}: Sequoia made it", what),
                            Err(e) if version == 4 => {
                                // Without the hash algorithm,
                                // nobody can make or check the
                                // signature.
                                assert!(! hash.is_supported(),
                                        "{}: {}", what, e);
                                eprintln!("{}: {} is not supported by \
                                           the cryptographic backend",
                                          what, hash);
                                continue;
                            }
                            Err(_) => {
                                // The SHA2-256 signature, claiming
                                // to use the weak hash algorithm.
                                // The hash algorithm is the fourth
                                // octet of a v6 signature (RFC 9580,
                                // Section 5.2.3).
                                assert_eq!(good_body[0], 6);
                                assert_eq!(good_body[3],
                                           u8::from(HashAlgorithm::SHA256));
                                let mut body = good_body.clone();
                                body[3] = hash.into();
                                signature_packet(&body)
                            }
                        };
                        check(&cert, &subkey, &packet, false, &what)?;
                        tested += 1;
                    }
                }
            }
        }

        // One v4 and two v6 subkeys, three hash algorithms, two
        // times, except for MD5 with v4 if the backend lacks it.
        assert!(tested >= 3 * 3 * 2 - 2, "{}", tested);
        Ok(())
    }

    /// Returns what rnp_key_get_protection_type reports.
    fn protection_type(key: *mut RnpKey) -> String {
        let mut typ: *const c_char = std::ptr::null();
        let r = unsafe { rnp_key_get_protection_type(key, &mut typ) };
        assert_eq!(r, RNP_SUCCESS);
        let result = unsafe {
            std::ffi::CStr::from_ptr(typ).to_str().unwrap().to_string()
        };
        unsafe { crate::buffer::rnp_buffer_destroy(typ as *mut _) };
        result
    }

    /// Returns what rnp_key_is_protected, rnp_key_have_secret and
    /// rnp_key_is_locked report.
    fn protected_secret_locked(key: *mut RnpKey) -> (bool, bool, bool) {
        let mut protected = false;
        let r = unsafe { rnp_key_is_protected(key, &mut protected) };
        assert_eq!(r, RNP_SUCCESS);
        let mut secret = false;
        let r = unsafe { rnp_key_have_secret(key, &mut secret) };
        assert_eq!(r, RNP_SUCCESS);
        let mut locked = false;
        let r = unsafe { rnp_key_is_locked(key, &mut locked) };
        assert_eq!(r, RNP_SUCCESS);
        (protected, secret, locked)
    }

    fn unlock(key: *mut RnpKey, password: &str) -> RnpResult {
        let password = CString::new(password).unwrap();
        unsafe { rnp_key_unlock(key, password.as_ptr()) }
    }

    fn protect(key: *mut RnpKey, password: &str) -> RnpResult {
        let password = CString::new(password).unwrap();
        // Like Thunderbird: no cipher, mode, hash or iterations.
        unsafe {
            rnp_key_protect(key, password.as_ptr(), std::ptr::null(),
                            std::ptr::null(), std::ptr::null(), 0)
        }
    }

    fn unprotect(key: *mut RnpKey, password: &str) -> RnpResult {
        let password = CString::new(password).unwrap();
        unsafe { rnp_key_unprotect(key, password.as_ptr()) }
    }

    /// Returns the key with the fingerprint as it is in the keystore.
    fn stored_key(ctx: *mut RnpContext, cert: &openpgp::Fingerprint,
                  key: &openpgp::Fingerprint)
                  -> Key<openpgp::packet::key::SecretParts, UnspecifiedRole>
    {
        let ks = unsafe { &*ctx }.certs.read();
        let cert = ks.by_primary_fp(cert).unwrap();
        let ka = cert.keys().key_handle(key.clone()).next().unwrap();
        ka.key().clone().parts_into_secret().unwrap()
    }

    /// Every way Thunderbird gets a handle for a key of the
    /// certificate: by fingerprint, key ID and keygrip, the primary
    /// key by its user ID, and a subkey through the handle of its
    /// primary key.  Returns how the handle was found, the key's
    /// fingerprint, and the handle.
    fn every_handle(ctx: *mut RnpContext, cert: &Cert, userid: &str)
                    -> Vec<(&'static str, openpgp::Fingerprint, *mut RnpKey)>
    {
        let mut handles = Vec::new();
        for ka in cert.keys() {
            let fp = ka.key().fingerprint();
            let key = locate(ctx, &fp);
            let grip = get_string(|s| unsafe { rnp_key_get_grip(key, s) })
                .unwrap();
            let keyid = format!("{:X}", ka.key().keyid());
            handles.push(("fingerprint", fp.clone(), key));
            for (kind, id) in [("keyid", keyid), ("grip", grip)] {
                let key = locate_by(ctx, kind, &id);
                assert!(! key.is_null());
                handles.push((kind, fp.clone(), key));
            }
        }

        let primary = locate_by(ctx, "userid", userid);
        assert!(! primary.is_null());
        for (i, ka) in cert.keys().subkeys().enumerate() {
            let mut subkey: *mut RnpKey = std::ptr::null_mut();
            let r = unsafe { rnp_key_get_subkey_at(primary, i, &mut subkey) };
            assert_eq!(r, RNP_SUCCESS);
            handles.push(("subkey_at", ka.key().fingerprint(), subkey));
        }
        handles.push(("userid", cert.fingerprint(), primary));
        handles
    }

    /// A v6 certificate with a primary key, a signing subkey and an
    /// encryption subkey, using classic algorithms, so that every
    /// backend has them.
    fn v6_cert(userid: &str) -> Cert {
        openpgp::cert::CertBuilder::new()
            .set_profile(openpgp::Profile::RFC9580).unwrap()
            .set_cipher_suite(openpgp::cert::CipherSuite::Cv25519)
            .add_userid(userid)
            .add_signing_subkey()
            .add_transport_encryption_subkey()
            .generate().unwrap().0
    }

    /// Replaces every secret key of the certificate with one that is
    /// protected with the password, cheaply.
    fn protect_cheaply(cert: Cert, password: &str) -> Cert {
        use openpgp::cert::amalgamation::key::PrimaryKey;
        use crate::testdata::protection::protect_cheaply;
        let password = password.into();
        let mut packets: Vec<openpgp::Packet> = Vec::new();
        for ka in cert.keys().secret() {
            let key = protect_cheaply(ka.key().clone(), &password);
            packets.push(if ka.primary() {
                key.role_into_primary().into()
            } else {
                key.role_into_subordinate().into()
            });
        }
        cert.insert_packets(packets).unwrap().0
    }

    /// A password-protected v6 key can be unlocked through every
    /// handle Thunderbird can get for it.
    ///
    /// The key material of a v6 key is usually protected using AEAD
    /// (S2K usage octet 253), and Sequoia decrypts it only if it
    /// knows whether the key is a primary key or a subkey.  The
    /// handles for a primary key found by user ID and for a subkey
    /// found through its primary key had lost that (F155 of the
    /// project's status).
    #[test]
    fn v6_unlock_every_handle() -> openpgp::Result<()> {
        let userid = "Bob <bob@example.org>";
        let unprotected = v6_cert(userid);
        let cert = protect_cheaply(unprotected.clone(), "bob's password");
        for ka in cert.keys().secret() {
            assert!(ka.key().secret().is_encrypted());
        }

        let ctx = new_ctx();
        let (status, _) = import_keys(
            ctx, &cert.as_tsk().to_vec()?,
            RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS);
        assert_eq!(status, RNP_SUCCESS);

        let handles = every_handle(ctx, &cert, userid);
        assert_eq!(handles.len(), 3 * 3 + 2 + 1);
        for (how, fp, key) in handles {
            assert_eq!(unsafe { &*key }.fingerprint(), fp, "{}", how);
            assert_eq!(protection_type(key), "AEAD-encrypted", "{}", how);
            assert_eq!(protected_secret_locked(key), (true, true, true),
                       "{} {}", how, fp);
            assert_ne!(unlock(key, "not bob's password"), RNP_SUCCESS,
                       "{} {}", how, fp);
            assert_eq!(protected_secret_locked(key), (true, true, true),
                       "{} {}", how, fp);
            assert_eq!(unlock(key, "bob's password"), RNP_SUCCESS,
                       "{} {}", how, fp);
            assert_eq!(protected_secret_locked(key), (true, true, false),
                       "{} {}", how, fp);
            let r = unsafe { rnp_key_lock(key) };
            assert_eq!(r, RNP_SUCCESS);
            assert_eq!(protected_secret_locked(key), (true, true, true),
                       "{} {}", how, fp);
            let r = unsafe { rnp_key_handle_destroy(key) };
            assert_eq!(r, RNP_SUCCESS);
        }

        // The protection can be removed through the handles that had
        // lost the role: the primary key by user ID, the subkeys
        // through it.
        let mut unprotected_keys = Vec::new();
        for (how, fp, key) in every_handle(ctx, &cert, userid) {
            if how == "userid" || how == "subkey_at" {
                assert_ne!(unprotect(key, "not bob's password"), RNP_SUCCESS,
                           "{} {}", how, fp);
                assert_eq!(unprotect(key, "bob's password"), RNP_SUCCESS,
                           "{} {}", how, fp);
                assert_eq!(protection_type(key), "None", "{} {}", how, fp);
                unprotected_keys.push(fp);
            }
            let r = unsafe { rnp_key_handle_destroy(key) };
            assert_eq!(r, RNP_SUCCESS);
        }
        unprotected_keys.sort();
        let mut all: Vec<_> = cert.keys().map(|ka| ka.key().fingerprint())
            .collect();
        all.sort();
        assert_eq!(unprotected_keys, all);
        let r = unsafe { rnp_ffi_destroy(ctx) };
        assert_eq!(r, RNP_SUCCESS);

        // And it can be protected and unprotected through the
        // handles that had lost the role, and by fingerprint.  (The
        // S2K is the expensive one here.)
        let ctx = new_ctx();
        let (status, _) = import_keys(
            ctx, &unprotected.as_tsk().to_vec()?,
            RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS);
        assert_eq!(status, RNP_SUCCESS);
        for (how, fp, key) in every_handle(ctx, &unprotected, userid) {
            if how != "fingerprint" && how != "userid" && how != "subkey_at" {
                let r = unsafe { rnp_key_handle_destroy(key) };
                assert_eq!(r, RNP_SUCCESS);
                continue;
            }
            assert_eq!(protection_type(key), "None", "{} {}", how, fp);
            assert_eq!(protect(key, "new password"), RNP_SUCCESS,
                       "{} {}", how, fp);
            crate::testdata::protection::assert_v6_protection(
                &stored_key(ctx, &unprotected.fingerprint(), &fp));
            assert_eq!(protection_type(key), "AEAD-encrypted",
                       "{} {}", how, fp);
            assert_eq!(unprotect(key, "new password"), RNP_SUCCESS,
                       "{} {}", how, fp);
            assert_eq!(protection_type(key), "None", "{} {}", how, fp);
            let r = unsafe { rnp_key_handle_destroy(key) };
            assert_eq!(r, RNP_SUCCESS);
        }
        let r = unsafe { rnp_ffi_destroy(ctx) };
        assert_eq!(r, RNP_SUCCESS);
        Ok(())
    }

    /// A GnuPG "dummy" key, whose secret key material is elsewhere,
    /// is reported as before, also with AEAD, like RNP does.
    #[test]
    fn protection_type_gnu_dummy() -> openpgp::Result<()> {
        use openpgp::cert::amalgamation::key::PrimaryKey;
        use openpgp::crypto::S2K;
        use openpgp::packet::key::{Encrypted, SecretKeyMaterial};
        use openpgp::types::{AEADAlgorithm, SymmetricAlgorithm};

        let cert = v6_cert("Bob <bob@example.org>");
        let ctx = new_ctx();
        for (aead, mode, expected) in [
            (false, 1, "GPG-None"), (true, 1, "GPG-None"),
            (false, 2, "GPG-Smartcard"), (true, 2, "GPG-Smartcard"),
        ] {
            let mut packets: Vec<openpgp::Packet> = Vec::new();
            for ka in cert.keys().secret() {
                let (key, _) = ka.key().clone().take_secret();
                let s2k = S2K::Private {
                    tag: 101,
                    parameters: Some(vec![mode].into()),
                };
                let encrypted = if aead {
                    Encrypted::new_aead(s2k, SymmetricAlgorithm::AES256,
                                        AEADAlgorithm::OCB,
                                        vec![0; 15].into(),
                                        vec![].into())
                } else {
                    Encrypted::new(
                        s2k, SymmetricAlgorithm::AES256,
                        Some(openpgp::crypto::mpi::SecretKeyChecksum::SHA1),
                        vec![].into())
                };
                let key = key.add_secret(SecretKeyMaterial::from(encrypted)).0;
                packets.push(if ka.primary() {
                    key.role_into_primary().into()
                } else {
                    key.role_into_subordinate().into()
                });
            }
            let dummy = cert.clone().insert_packets(packets)?.0;
            let (status, _) = import_keys(
                ctx, &dummy.as_tsk().to_vec()?,
                RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS);
            assert_eq!(status, RNP_SUCCESS);
            for ka in dummy.keys() {
                let fp = ka.key().fingerprint();
                let stored = stored_key(ctx, &dummy.fingerprint(), &fp);
                if let SecretKeyMaterial::Encrypted(e) = stored.secret() {
                    assert_eq!(e.aead_algo().is_some(), aead);
                } else {
                    panic!("not a dummy");
                }
                let key = locate(ctx, &fp);
                assert_eq!(protection_type(key), expected,
                           "aead: {}, mode {}", aead, mode);
                let r = unsafe { rnp_key_handle_destroy(key) };
                assert_eq!(r, RNP_SUCCESS);
            }
        }
        let r = unsafe { rnp_ffi_destroy(ctx) };
        assert_eq!(r, RNP_SUCCESS);
        Ok(())
    }

    /// Changing the expiration of a password-protected v6 key asks
    /// for the password once per key that signs, and works with the
    /// right one.  The primary key is decrypted with its certificate
    /// given, which is how its role is known there (F155 of the
    /// project's status).  What the new signatures look like is
    /// W5c's.
    #[test]
    fn v6_set_expiration_protected() -> openpgp::Result<()> {
        use crate::op_verify::tests::{Passwords, password_cb};

        let userid = "Bob <bob@example.org>";
        let cert = protect_cheaply(v6_cert(userid), "bob's password");
        let ctx = new_ctx();
        let (status, _) = import_keys(
            ctx, &cert.as_tsk().to_vec()?,
            RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS);
        assert_eq!(status, RNP_SUCCESS);
        let mut passwords = Passwords { password: None, calls: 0 };
        let r = unsafe {
            crate::rnp_ffi_set_pass_provider(
                ctx, password_cb, &mut passwords as *mut _ as *mut c_void)
        };
        assert_eq!(r, RNP_SUCCESS);

        // A handle made by user ID, and for comparison by
        // fingerprint.
        for (key, how) in [(locate_by(ctx, "userid", userid), "userid"),
                           (locate(ctx, &cert.fingerprint()), "fingerprint")]
        {
            assert!(! key.is_null());
            passwords.password = Some("not bob's password");
            let r = unsafe { rnp_key_set_expiration(key, 100 * DAY) };
            assert_ne!(r, RNP_SUCCESS, "{}", how);

            passwords.password = Some("bob's password");
            passwords.calls = 0;
            let r = unsafe { rnp_key_set_expiration(key, 200 * DAY) };
            assert_eq!(r, RNP_SUCCESS, "{}", how);
            assert_eq!(passwords.calls, 1, "{}", how);
            let mut expiration = 0;
            let r = unsafe { rnp_key_get_expiration(key, &mut expiration) };
            assert_eq!(r, RNP_SUCCESS);
            assert_eq!(expiration, 200 * DAY, "{}", how);
            let r = unsafe { rnp_key_handle_destroy(key) };
            assert_eq!(r, RNP_SUCCESS);
        }

        let r = unsafe { rnp_ffi_destroy(ctx) };
        assert_eq!(r, RNP_SUCCESS);
        Ok(())
    }

    /// What Thunderbird does with a secret key: it protects it with
    /// its own password, unlocks it, protects it with another
    /// password while it is unlocked, and removes the protection.
    ///
    /// A v6 key is protected using AEAD with AES-256 and OCB, and the
    /// iterated and salted S2K (answer 11b); a v4 key as before.
    #[test]
    fn protect_like_thunderbird() -> openpgp::Result<()> {
        use openpgp::cert::amalgamation::key::PrimaryKey;
        use crate::testdata::protection::{
            assert_protected_as_before,
            assert_v6_protection,
        };

        let v4 = openpgp::cert::CertBuilder::new()
            .set_cipher_suite(openpgp::cert::CipherSuite::Cv25519)
            .add_userid("Carol <carol@example.org>")
            .add_signing_subkey()
            .add_transport_encryption_subkey()
            .generate()?.0;
        let userid = "Bob <bob@example.org>";
        let v6 = v6_cert(userid);
        for cert in [&v4, &v6] {
            for ka in cert.keys() {
                assert!(! ka.key().clone().parts_into_secret()?
                        .secret().is_encrypted());
            }
        }

        let ctx = new_ctx();
        for cert in [&v4, &v6] {
            let (status, _) = import_keys(
                ctx, &cert.as_tsk().to_vec()?,
                RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS);
            assert_eq!(status, RNP_SUCCESS);
        }

        // The password callback is not called: Thunderbird passes
        // the passwords.
        let calls = std::sync::atomic::AtomicUsize::new(0);
        unsafe extern "C" fn no_password(
            _ctx: *mut RnpContext, cookie: *mut c_void,
            _key: *const RnpKey, _pgp_context: *const c_char,
            _buf: *mut c_char, _buf_len: size_t) -> bool
        {
            let calls = &*(cookie as *const std::sync::atomic::AtomicUsize);
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            false
        }
        let r = unsafe {
            crate::rnp_ffi_set_pass_provider(
                ctx, no_password, &calls as *const _ as *mut c_void)
        };
        assert_eq!(r, RNP_SUCCESS);

        for cert in [&v4, &v6] {
            for ka in cert.keys() {
                let fp = ka.key().fingerprint();
                let key = locate(ctx, &fp);
                let check = |key: *mut RnpKey| {
                    let stored = stored_key(ctx, &cert.fingerprint(), &fp);
                    if stored.version() == 6 {
                        assert_eq!(protection_type(key), "AEAD-encrypted");
                        assert_v6_protection(&stored);
                    } else {
                        assert_eq!(protection_type(key), "Encrypted-Hashed");
                        assert_protected_as_before(&stored);
                    }
                    // The handle has the new key material too.
                    assert_eq!(unsafe { &*key }.key.clone()
                               .parts_into_secret().unwrap().secret(),
                               stored.secret());
                };

                assert_eq!(protection_type(key), "None");
                assert_eq!(protected_secret_locked(key), (false, true, true));
                assert_eq!(protect(key, "first"), RNP_SUCCESS, "{}", fp);
                check(key);
                assert_eq!(protected_secret_locked(key), (true, true, true));

                // Wrong passwords are tried with the primary keys only,
                // because the S2K is expensive.
                let primary = ka.primary();
                if primary {
                    assert_ne!(unlock(key, "second"), RNP_SUCCESS, "{}", fp);
                }
                assert_eq!(unlock(key, "first"), RNP_SUCCESS, "{}", fp);
                assert_eq!(protected_secret_locked(key), (true, true, false));

                // While the key is unlocked, it is protected with
                // another password without asking for the old one.
                assert_eq!(protect(key, "second"), RNP_SUCCESS, "{}", fp);
                check(key);
                let r = unsafe { rnp_key_lock(key) };
                assert_eq!(r, RNP_SUCCESS);
                if primary {
                    assert_ne!(unlock(key, "first"), RNP_SUCCESS, "{}", fp);
                }

                // A new handle sees the same.
                let other = locate(ctx, &fp);
                check(other);
                if primary {
                    assert_ne!(unprotect(other, "first"), RNP_SUCCESS,
                               "{}", fp);
                }
                assert_eq!(unprotect(other, "second"), RNP_SUCCESS, "{}", fp);
                assert_eq!(protection_type(other), "None");
                assert_eq!(protected_secret_locked(other),
                           (false, true, true));
                assert!(! stored_key(ctx, &cert.fingerprint(), &fp)
                        .secret().is_encrypted());

                for k in [key, other] {
                    let r = unsafe { rnp_key_handle_destroy(k) };
                    assert_eq!(r, RNP_SUCCESS);
                }
            }
        }
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);

        let r = unsafe { rnp_ffi_destroy(ctx) };
        assert_eq!(r, RNP_SUCCESS);
        Ok(())
    }

    /// The keys of RFC 9980, Appendix A, can be protected and
    /// unlocked through the interface, on every backend: protecting
    /// and unlocking do not use the algorithms.
    #[test]
    fn rfc9980_protect() -> openpgp::Result<()> {
        use crate::testdata::rfc9980;
        use crate::testdata::protection::{
            assert_protected_as_before,
            assert_v6_protection,
        };

        let ctx = new_ctx();
        for v in rfc9980::VECTORS {
            let tsk = Cert::from_bytes(v.tsk)?;
            let (status, _) = import_keys(
                ctx, v.tsk,
                RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS);
            assert_eq!(status, RNP_SUCCESS, "{}", v.section);

            for ka in tsk.keys() {
                let fp = ka.key().fingerprint();
                let key = locate(ctx, &fp);
                assert_eq!(protection_type(key), "None", "{}", v.section);
                assert_eq!(protect(key, v.section), RNP_SUCCESS,
                           "{}", v.section);
                let stored = stored_key(ctx, &tsk.fingerprint(), &fp);
                if v.version == 6 {
                    assert_eq!(protection_type(key), "AEAD-encrypted");
                    assert_v6_protection(&stored);
                } else {
                    // A.2.1: the v4 key, and its ML-KEM-768+X25519
                    // subkey, are protected as v4 keys were before,
                    // like in RNP.
                    assert_eq!(protection_type(key), "Encrypted-Hashed");
                    assert_protected_as_before(&stored);
                }
                assert_eq!(protected_secret_locked(key), (true, true, true));
                assert_eq!(unlock(key, v.section), RNP_SUCCESS,
                           "{}", v.section);
                // What we unlocked is what was imported.
                assert_eq!(unsafe { &*ctx }.key_unlocked_ref(
                    &ka.key().clone().parts_into_unspecified()
                        .role_into_unspecified()).unwrap().secret(),
                           ka.key().clone().parts_into_secret()?.secret(),
                           "{}", v.section);
                let r = unsafe { rnp_key_handle_destroy(key) };
                assert_eq!(r, RNP_SUCCESS);
            }
        }
        let r = unsafe { rnp_ffi_destroy(ctx) };
        assert_eq!(r, RNP_SUCCESS);
        Ok(())
    }

    /// A key protected using Argon2, which is only used with AEAD
    /// (RFC 9580, Section 3.7.2.1), is reported as protected, with
    /// its secret key material, so that Thunderbird sees it.  It used
    /// to be reported with the protection type "Unknown", which
    /// Thunderbird takes for no secret key material.
    #[test]
    fn argon2_protected_keys() -> openpgp::Result<()> {
        use openpgp::cert::amalgamation::key::PrimaryKey;
        use openpgp::crypto::S2K;
        use openpgp::types::{AEADAlgorithm, SymmetricAlgorithm};

        // RFC 9580, Appendix A.5.  Its Argon2 parameters ask for 2 GiB
        // of memory, so we do not unlock it here.
        let a5 = Cert::from_bytes(
            include_bytes!("../tests/data/rfc9580/A.5.asc"))?;
        for ka in a5.keys() {
            match ka.key().clone().parts_into_secret()?.secret() {
                openpgp::packet::key::SecretKeyMaterial::Encrypted(e) => {
                    assert!(matches!(e.s2k(), S2K::Argon2 { m: 21, .. }));
                    assert_eq!(e.aead_algo(), Some(AEADAlgorithm::OCB));
                },
                _ => panic!("A.5 is locked"),
            }
        }

        // The same kind of protection, with parameters that are cheap.
        let password = "argon2 password";
        let userid = "Bob <bob@example.org>";
        let bob = v6_cert(userid);
        let mut packets: Vec<openpgp::Packet> = Vec::new();
        for ka in bob.keys().secret() {
            let (key, mut secret) = ka.key().clone().take_secret();
            secret.encrypt_in_place_with(
                &key, S2K::argon2(1, 1, 10)?, SymmetricAlgorithm::AES256,
                Some(AEADAlgorithm::OCB), &password.into())?;
            let key = key.add_secret(secret).0;
            packets.push(if ka.primary() {
                key.role_into_primary().into()
            } else {
                key.role_into_subordinate().into()
            });
        }
        let bob = bob.insert_packets(packets)?.0;

        let ctx = new_ctx();
        for cert in [&a5, &bob] {
            let (status, _) = import_keys(
                ctx, &cert.as_tsk().to_vec()?,
                RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS);
            assert_eq!(status, RNP_SUCCESS);
            for ka in cert.keys() {
                let key = locate(ctx, &ka.key().fingerprint());
                assert_eq!(protection_type(key), "AEAD-encrypted");
                assert_eq!(protected_secret_locked(key), (true, true, true));
                let r = unsafe { rnp_key_handle_destroy(key) };
                assert_eq!(r, RNP_SUCCESS);
            }
        }

        for (how, fp, key) in every_handle(ctx, &bob, userid) {
            assert_ne!(unlock(key, "wrong"), RNP_SUCCESS, "{} {}", how, fp);
            assert_eq!(unlock(key, password), RNP_SUCCESS, "{} {}", how, fp);
            let r = unsafe { rnp_key_lock(key) };
            assert_eq!(r, RNP_SUCCESS);
            let r = unsafe { rnp_key_handle_destroy(key) };
            assert_eq!(r, RNP_SUCCESS);
        }

        // Removing the protection works too.
        for ka in bob.keys() {
            let key = locate(ctx, &ka.key().fingerprint());
            assert_eq!(unprotect(key, password), RNP_SUCCESS);
            assert_eq!(protection_type(key), "None");
            let r = unsafe { rnp_key_handle_destroy(key) };
            assert_eq!(r, RNP_SUCCESS);
        }

        let r = unsafe { rnp_ffi_destroy(ctx) };
        assert_eq!(r, RNP_SUCCESS);
        Ok(())
    }

    /// Replaces the protection of every secret key of the
    /// certificate with AEAD (AES-256, OCB) and the S2K, using the
    /// password.
    fn protect_with_s2k(cert: &Cert, s2k: &openpgp::crypto::S2K,
                        password: &str)
                        -> Cert
    {
        use openpgp::cert::amalgamation::key::PrimaryKey;
        use openpgp::types::{AEADAlgorithm, SymmetricAlgorithm};
        let mut packets: Vec<openpgp::Packet> = Vec::new();
        for ka in cert.keys().secret() {
            let (key, mut secret) = ka.key().clone().take_secret();
            if secret.is_encrypted() {
                secret = secret.decrypt(&key, &password.into()).unwrap();
            }
            secret.encrypt_in_place_with(
                &key, s2k.clone(), SymmetricAlgorithm::AES256,
                Some(AEADAlgorithm::OCB), &password.into()).unwrap();
            let key = key.add_secret(secret).0;
            packets.push(if ka.primary() {
                key.role_into_primary().into()
            } else {
                key.role_into_subordinate().into()
            });
        }
        cert.clone().insert_packets(packets).unwrap().0
    }

    /// Unlocking a secret key asks the context's policy about the
    /// key's S2K before a key is derived from the password (W5d,
    /// CVE-2026-115837 of sequoia-openpgp): where the policy refuses
    /// the key's Argon2 parameters, the key is neither unlocked nor
    /// unprotected, not even with the right password, in each of the
    /// three ways a password reaches it: `rnp_key_unlock`,
    /// `rnp_key_unprotect` with a password, and the password callback
    /// (here through `rnp_key_unprotect` without a password, which
    /// goes the way of signing and decrypting).  Where the policy
    /// accepts them, all three work.
    #[test]
    fn unlocking_asks_the_policy() -> openpgp::Result<()> {
        use openpgp::crypto::S2K;
        use openpgp::policy::Argon2Limit;
        use crate::op_verify::tests::{Passwords, password_cb};

        let password = "bob's password";
        let userid = "Bob <bob@example.org>";
        // Cheap parameters: t = 1, p = 1, m = 10 (1 MiB).
        let bob = protect_with_s2k(&v6_cert(userid), &S2K::argon2(1, 1, 10)?,
                                   password);

        for strict in [false, true] {
            let ctx = new_ctx();
            if strict {
                // At most m = 9.
                let mut policy = unsafe { &*ctx }.policy.write().unwrap();
                policy.standard_mut().clear_argon2_limits();
                policy.standard_mut().limit_argon2(
                    Argon2Limit::new(None, None, None, 9));
            }
            let (status, _) = import_keys(
                ctx, &bob.as_tsk().to_vec()?,
                RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS);
            assert_eq!(status, RNP_SUCCESS);
            let mut passwords = Passwords { password: Some(password),
                                            calls: 0 };
            let r = unsafe {
                crate::rnp_ffi_set_pass_provider(
                    ctx, password_cb, &mut passwords as *mut _ as *mut c_void)
            };
            assert_eq!(r, RNP_SUCCESS);
            let works = |r: RnpResult| (r == RNP_SUCCESS) == ! strict;

            for (how, fp, key) in every_handle(ctx, &bob, userid) {
                assert!(works(unlock(key, password)),
                        "strict: {}, {} {}", strict, how, fp);
                assert_eq!(protected_secret_locked(key), (true, true, strict),
                           "strict: {}, {} {}", strict, how, fp);
                let r = unsafe { rnp_key_lock(key) };
                assert_eq!(r, RNP_SUCCESS);
                let r = unsafe { rnp_key_handle_destroy(key) };
                assert_eq!(r, RNP_SUCCESS);
            }

            for (i, ka) in bob.keys().enumerate() {
                let fp = ka.key().fingerprint();
                let key = locate(ctx, &fp);
                passwords.calls = 0;
                let (r, callback) = if i % 2 == 0 {
                    (unsafe { rnp_key_unprotect(key, std::ptr::null()) }, 1)
                } else {
                    (unprotect(key, password), 0)
                };
                assert!(works(r), "strict: {}, {}", strict, fp);
                assert_eq!(passwords.calls, callback,
                           "strict: {}, {}", strict, fp);
                assert_eq!(protection_type(key),
                           if strict { "AEAD-encrypted" } else { "None" },
                           "strict: {}, {}", strict, fp);
                let stored = stored_key(ctx, &bob.fingerprint(), &fp);
                assert_eq!(stored.secret().is_encrypted(), strict);
                let r = unsafe { rnp_key_handle_destroy(key) };
                assert_eq!(r, RNP_SUCCESS);
            }

            let r = unsafe { rnp_ffi_destroy(ctx) };
            assert_eq!(r, RNP_SUCCESS);
        }
        Ok(())
    }

    /// With the standard policy's limits, a key whose Argon2
    /// parameters ask for 4 GiB of memory (m = 22) is refused
    /// quickly, before anything is derived from the password.  The
    /// key is protected cheaply and then given those parameters, so
    /// the password would not decrypt it anyway; what is tested is
    /// that it is not tried.
    #[test]
    fn unlocking_refuses_costly_argon2_quickly() -> openpgp::Result<()> {
        use openpgp::cert::amalgamation::key::PrimaryKey;
        use openpgp::crypto::S2K;
        use openpgp::packet::key::{Encrypted, SecretKeyMaterial};
        use std::time::{Duration, Instant};

        let password = "bob's password";
        let userid = "Bob <bob@example.org>";
        let bob = protect_with_s2k(&v6_cert(userid), &S2K::argon2(1, 1, 10)?,
                                   password);
        let mut packets: Vec<openpgp::Packet> = Vec::new();
        for ka in bob.keys().secret() {
            let (key, secret) = ka.key().clone().take_secret();
            let e = match secret {
                SecretKeyMaterial::Encrypted(e) => e,
                _ => panic!("protected above"),
            };
            let costly = S2K::Argon2 { salt: [7; 16], t: 1, p: 4, m: 22 };
            let e = Encrypted::new_aead(
                costly, e.algo(), e.aead_algo().unwrap(),
                e.aead_iv().unwrap().into(), e.ciphertext()?.into());
            let key = key.add_secret(e.into()).0;
            packets.push(if ka.primary() {
                key.role_into_primary().into()
            } else {
                key.role_into_subordinate().into()
            });
        }
        let bob = bob.insert_packets(packets)?.0;

        let ctx = new_ctx();
        let (status, _) = import_keys(
            ctx, &bob.as_tsk().to_vec()?,
            RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS);
        assert_eq!(status, RNP_SUCCESS);
        for ka in bob.keys() {
            let fp = ka.key().fingerprint();
            let key = locate(ctx, &fp);
            assert_eq!(protection_type(key), "AEAD-encrypted");
            for f in [unlock, unprotect] {
                let start = Instant::now();
                assert_ne!(f(key, password), RNP_SUCCESS, "{}", fp);
                assert!(start.elapsed() < Duration::from_secs(5),
                        "{}: {:?}", fp, start.elapsed());
            }
            assert_eq!(protected_secret_locked(key), (true, true, true));
            let r = unsafe { rnp_key_handle_destroy(key) };
            assert_eq!(r, RNP_SUCCESS);
        }
        let r = unsafe { rnp_ffi_destroy(ctx) };
        assert_eq!(r, RNP_SUCCESS);
        Ok(())
    }

    /// Exports a revocation certificate for the key.  Returns the
    /// status, and what was written.
    fn export_revocation(key: *mut RnpKey, hash: Option<&str>, code: &str,
                         reason: &str)
                         -> (RnpResult, Vec<u8>)
    {
        let hash = hash.map(|h| CString::new(h).unwrap());
        let code = CString::new(code).unwrap();
        let reason = CString::new(reason).unwrap();
        let output = output_to_memory();
        let r = unsafe {
            rnp_key_export_revocation(
                key, output, 0,
                hash.as_ref().map(|h| h.as_ptr()).unwrap_or(std::ptr::null()),
                code.as_ptr(), reason.as_ptr())
        };
        (r, output_into_vec(output))
    }

    /// Exports a revocation certificate for the key like Thunderbird
    /// does: armored, with RNP's defaults for the hash algorithm, the
    /// code, and the reason.
    fn export_revocation_like_thunderbird(key: *mut RnpKey) -> Vec<u8> {
        use crate::io::{rnp_output_finish, rnp_output_to_armor};

        let out_final = output_to_memory();
        let mut out_binary: *mut RnpOutput = std::ptr::null_mut();
        let r = unsafe {
            rnp_output_to_armor(out_final, &mut out_binary as *mut *mut _,
                                b"public key\x00".as_ptr() as *const c_char)
        };
        assert_eq!(r, RNP_SUCCESS);
        let r = unsafe {
            rnp_key_export_revocation(key, out_binary, 0, std::ptr::null(),
                                      std::ptr::null(), std::ptr::null())
        };
        assert_eq!(r, RNP_SUCCESS);
        let r = unsafe { rnp_output_finish(out_binary) };
        assert_eq!(r, RNP_SUCCESS);
        let r = unsafe { rnp_output_destroy(out_binary) };
        assert_eq!(r, RNP_SUCCESS);
        let data = output_into_vec(out_final);
        assert!(data.starts_with(b"-----BEGIN PGP PUBLIC KEY BLOCK-----"));
        data
    }

    /// Revokes the key.
    fn revoke(key: *mut RnpKey, hash: Option<&str>, code: &str, reason: &str)
              -> RnpResult
    {
        let hash = hash.map(|h| CString::new(h).unwrap());
        let code = CString::new(code).unwrap();
        let reason = CString::new(reason).unwrap();
        unsafe {
            rnp_key_revoke(
                key, 0,
                hash.as_ref().map(|h| h.as_ptr()).unwrap_or(std::ptr::null()),
                code.as_ptr(), reason.as_ptr())
        }
    }

    /// Imports signatures like Thunderbird does.  Returns the status,
    /// and for every signature the state for the public keyring, the
    /// state for the secret keyring, and the signer's fingerprint.
    fn import_signatures(ctx: *mut RnpContext, data: &[u8])
                         -> (RnpResult, Vec<(String, String, String)>)
    {
        use crate::import::rnp_import_signatures;

        let mut input: *mut RnpInput = std::ptr::null_mut();
        let r = unsafe {
            rnp_input_from_memory(
                &mut input as *mut *mut _, data.as_ptr(), data.len(), false)
        };
        assert_eq!(r, RNP_SUCCESS);
        let mut results: *mut c_char = std::ptr::null_mut();
        let status = unsafe {
            rnp_import_signatures(ctx, input, 0, &mut results as *mut *mut _)
        };
        let r = unsafe { rnp_input_destroy(input) };
        assert_eq!(r, RNP_SUCCESS);
        let mut sigs = Vec::new();
        if status == RNP_SUCCESS {
            assert!(! results.is_null());
            let json: serde_json::Value = serde_json::from_str(unsafe {
                std::ffi::CStr::from_ptr(results).to_str().unwrap()
            }).unwrap();
            unsafe { crate::buffer::rnp_buffer_destroy(results as *mut _) };
            for s in json["sigs"].as_array().unwrap() {
                sigs.push((s["public"].as_str().unwrap().to_string(),
                           s["secret"].as_str().unwrap().to_string(),
                           s["signer fingerprint"].as_str().unwrap()
                           .to_string()));
            }
        } else {
            assert!(results.is_null());
        }
        (status, sigs)
    }

    /// Returns the packets.
    fn parse_packets(data: &[u8]) -> Vec<Packet> {
        openpgp::PacketPile::from_bytes(data).unwrap().into_children()
            .collect()
    }

    /// Returns the revocation signatures of the key in the context's
    /// keystore.
    fn stored_revocations(ctx: *mut RnpContext, cert: &openpgp::Fingerprint,
                          key: &openpgp::Fingerprint)
                          -> Vec<Signature>
    {
        let ks = unsafe { &*ctx }.certs.read();
        let cert = ks.by_primary_fp(cert).unwrap();
        let ka = cert.keys().key_handle(key.clone()).next().unwrap();
        ka.self_revocations().cloned().collect()
    }

    /// Checks that the key's revocation signature is valid and has
    /// the code and the reason.
    fn assert_revoked(key: *mut RnpKey, code: &str, reason: &[u8]) {
        use crate::signature::{
            rnp_signature_handle_destroy,
            rnp_signature_is_valid,
        };

        assert!(is_revoked(key));
        let sig = revocation_signature(key);
        assert!(! sig.is_null());
        assert_eq!(get_revocation_reason(sig), (code.to_string(),
                                                reason.to_vec()));
        let r = unsafe { rnp_signature_is_valid(sig, 0) };
        assert_eq!(r, RNP_SUCCESS);
        let r = unsafe { rnp_signature_handle_destroy(sig) };
        assert_eq!(r, RNP_SUCCESS);
    }

    /// The rules for the primary key and the hash algorithm of a
    /// revocation signature.
    #[test]
    fn revocation_rules() {
        use PublicKeyAlgorithm::*;
        use crate::testdata::key_version_binding::ALGORITHMS;

        // RFC 9980, Section 3.5: only v6 keys may make signatures
        // using the signature algorithms of RFC 9980.  The ML-KEM
        // composites cannot make revocations, but they are not
        // allowed as v4 primary keys either.
        for algo in ALGORITHMS {
            assert!(check_revoker(6, algo).is_ok(), "{}", algo);
            assert!(check_revoker(4, algo).is_err(), "{}", algo);
        }
        #[allow(deprecated)]
        for algo in [EdDSA, Ed25519, Ed448, RSAEncryptSign, DSA, ECDSA,
                     Unknown(37), Unknown(100)]
        {
            assert!(check_revoker(4, algo).is_ok(), "{}", algo);
            assert!(check_revoker(6, algo).is_ok(), "{}", algo);
        }

        // RFC 9980, Sections 5.3.1 and 6.2.1: at least 256 bits.
        for algo in [MLDSA65_Ed25519, MLDSA87_Ed448,
                     SLHDSA128s, SLHDSA128f, SLHDSA256s]
        {
            assert_eq!(revocation_hash_algo(None, algo), None);
            #[allow(deprecated)]
            for (requested, used) in [
                (HashAlgorithm::MD5, HashAlgorithm::SHA256),
                (HashAlgorithm::SHA1, HashAlgorithm::SHA256),
                (HashAlgorithm::RipeMD, HashAlgorithm::SHA256),
                (HashAlgorithm::SHA224, HashAlgorithm::SHA256),
                (HashAlgorithm::SHA256, HashAlgorithm::SHA256),
                (HashAlgorithm::SHA384, HashAlgorithm::SHA384),
                (HashAlgorithm::SHA512, HashAlgorithm::SHA512),
                (HashAlgorithm::SHA3_256, HashAlgorithm::SHA3_256),
                (HashAlgorithm::SHA3_512, HashAlgorithm::SHA3_512),
            ] {
                assert_eq!(revocation_hash_algo(Some(requested), algo),
                           Some(used), "{} {}", algo, requested);
            }
        }

        // Other algorithms get what the caller asked for, as before.
        #[allow(deprecated)]
        for algo in [EdDSA, Ed25519, RSAEncryptSign, DSA,
                     MLKEM768_X25519, MLKEM1024_X448, Unknown(37)]
        {
            assert_eq!(revocation_hash_algo(None, algo), None);
            for h in [HashAlgorithm::SHA1, HashAlgorithm::SHA224,
                      HashAlgorithm::SHA512]
            {
                assert_eq!(revocation_hash_algo(Some(h), algo), Some(h),
                           "{} {}", algo, h);
            }
        }
    }

    /// A revocation certificate of a v6 key includes the primary key
    /// (RFC 9580, Sections 10.1.2 and 10.1.3), and Thunderbird can
    /// import what it exports, with either of the functions it uses.
    /// A revocation certificate without the primary key, as RNP
    /// writes it, can still be imported.
    ///
    /// The key uses classic algorithms, so that every backend has
    /// them.
    #[test]
    fn v6_revocation_certificate() -> openpgp::Result<()> {
        use openpgp::packet::Tag;

        let userid = "Bob <bob@example.org>";
        let cert = v6_cert(userid);
        let primary = cert.primary_key().key().clone().parts_into_public();
        let ctx = ctx_with_tsk(&cert)?;
        let key = locate(ctx, &cert.fingerprint());

        let (r, data) = export_revocation(key, None, "superseded",
                                          "I have a new key");
        assert_eq!(r, RNP_SUCCESS);
        let packets = parse_packets(&data);
        assert_eq!(packets.iter().map(|p| p.tag()).collect::<Vec<_>>(),
                   vec![Tag::PublicKey, Tag::Signature]);
        match &packets[0] {
            Packet::PublicKey(k) => {
                assert_eq!(k, &primary);
                assert!(! k.has_secret());
            },
            p => panic!("expected the primary key, got {:?}", p),
        }
        let sig = match &packets[1] {
            Packet::Signature(sig) => sig.clone(),
            p => panic!("expected a signature, got {:?}", p),
        };
        assert_eq!(sig.version(), 6);
        assert_eq!(sig.typ(), openpgp::types::SignatureType::KeyRevocation);
        assert_eq!(sig.hash_algo(), HashAlgorithm::SHA512);
        sig.clone().verify_primary_key_revocation(&primary, &primary)?;
        // Exporting does not revoke the key.
        assert!(! is_revoked(key));
        let r = unsafe { rnp_key_handle_destroy(key) };
        assert_eq!(r, RNP_SUCCESS);

        let armored = export_revocation_like_thunderbird(
            locate(ctx, &cert.fingerprint()));
        assert_eq!(parse_packets(&armored).iter().map(|p| p.tag())
                   .collect::<Vec<_>>(),
                   vec![Tag::PublicKey, Tag::Signature]);

        let public = cert.clone().strip_secret_key_material();
        let sig_only = Packet::from(sig).to_vec()?;
        for (how, data) in [("rnp_import_signatures, binary", &data),
                            ("rnp_import_signatures, armored", &armored),
                            ("rnp_import_signatures, signature only",
                             &sig_only)]
        {
            let ctx = ctx_with_certs(&[&public]);
            let (r, sigs) = import_signatures(ctx, data);
            assert_eq!(r, RNP_SUCCESS, "{}", how);
            assert_eq!(sigs, vec![("new".to_string(),
                                   "unknown key".to_string(),
                                   cert.fingerprint().to_hex())],
                       "{}", how);
            let key = locate(ctx, &cert.fingerprint());
            if how.ends_with("armored") {
                assert_revoked(key, "no", b"");
            } else {
                assert_revoked(key, "superseded", b"I have a new key");
            }
            let r = unsafe { rnp_key_handle_destroy(key) };
            assert_eq!(r, RNP_SUCCESS);
            let r = unsafe { rnp_ffi_destroy(ctx) };
            assert_eq!(r, RNP_SUCCESS);
        }

        // Importing it as a key block.
        let ctx2 = ctx_with_certs(&[&public]);
        let (r, _) = import_keys(ctx2, &armored, RNP_LOAD_SAVE_PUBLIC_KEYS);
        assert_eq!(r, RNP_SUCCESS);
        let key = locate(ctx2, &cert.fingerprint());
        assert_revoked(key, "no", b"");
        let r = unsafe { rnp_key_handle_destroy(key) };
        assert_eq!(r, RNP_SUCCESS);
        let r = unsafe { rnp_ffi_destroy(ctx2) };
        assert_eq!(r, RNP_SUCCESS);

        // A primary key packet is the only other packet that is
        // accepted, and only a v6 one.
        let v4 = openpgp::cert::CertBuilder::new().add_userid("alice")
            .generate()?.0;
        let v4_key = Packet::from(v4.primary_key().key().clone()
                                  .parts_into_public()).to_vec()?;
        let subkey = Packet::from(cert.keys().subkeys().next().unwrap().key()
                                  .clone().parts_into_public()).to_vec()?;
        let userid = Packet::from(UserID::from(userid)).to_vec()?;
        for (how, prefix) in [("v4 primary key", &v4_key),
                              ("subkey", &subkey),
                              ("user ID", &userid)]
        {
            let ctx = ctx_with_certs(&[&public]);
            let mut bad = prefix.clone();
            bad.extend_from_slice(&sig_only);
            let (r, _) = import_signatures(ctx, &bad);
            assert_eq!(r, RNP_ERROR_GENERIC, "{}", how);
            let key = locate(ctx, &cert.fingerprint());
            assert!(! is_revoked(key), "{}", how);
            let r = unsafe { rnp_key_handle_destroy(key) };
            assert_eq!(r, RNP_SUCCESS);
            let r = unsafe { rnp_ffi_destroy(ctx) };
            assert_eq!(r, RNP_SUCCESS);
        }

        let r = unsafe { rnp_ffi_destroy(ctx) };
        assert_eq!(r, RNP_SUCCESS);
        Ok(())
    }

    /// A revocation certificate of a v4 key is the signature alone,
    /// and the hash algorithm is the one the caller asked for, as
    /// before.
    #[test]
    fn v4_revocation_certificate() -> openpgp::Result<()> {
        use openpgp::packet::Tag;

        let cert = openpgp::cert::CertBuilder::new()
            .set_cipher_suite(openpgp::cert::CipherSuite::Cv25519)
            .add_userid("alice")
            .add_transport_encryption_subkey()
            .generate()?.0;
        let ctx = ctx_with_tsk(&cert)?;
        let key = locate(ctx, &cert.fingerprint());
        for (hash, used) in [(None, HashAlgorithm::SHA512),
                             (Some("SHA224"), HashAlgorithm::SHA224),
                             (Some("SHA256"), HashAlgorithm::SHA256)]
        {
            let (r, data) = export_revocation(key, hash, "retired", "");
            assert_eq!(r, RNP_SUCCESS);
            let packets = parse_packets(&data);
            assert_eq!(packets.iter().map(|p| p.tag()).collect::<Vec<_>>(),
                       vec![Tag::Signature]);
            match &packets[0] {
                Packet::Signature(sig) => {
                    assert_eq!(sig.version(), 4);
                    assert_eq!(sig.hash_algo(), used);
                },
                p => panic!("expected a signature, got {:?}", p),
            }
        }

        // Revoking the subkey.
        let subkey = cert.keys().subkeys().next().unwrap().key()
            .fingerprint();
        let sk = locate(ctx, &subkey);
        assert_eq!(revoke(sk, Some("SHA224"), "retired", ""), RNP_SUCCESS);
        assert!(is_revoked(sk));
        let revs = stored_revocations(ctx, &cert.fingerprint(), &subkey);
        assert_eq!(revs.len(), 1);
        assert_eq!(revs[0].version(), 4);
        assert_eq!(revs[0].hash_algo(), HashAlgorithm::SHA224);
        let r = unsafe { rnp_key_handle_destroy(sk) };
        assert_eq!(r, RNP_SUCCESS);

        let r = unsafe { rnp_key_handle_destroy(key) };
        assert_eq!(r, RNP_SUCCESS);
        let r = unsafe { rnp_ffi_destroy(ctx) };
        assert_eq!(r, RNP_SUCCESS);
        Ok(())
    }

    /// Revoking the keys of RFC 9980, Appendix A, and their subkeys.
    ///
    /// The revocations are made by the primary key, have its version,
    /// and use a hash algorithm with a digest of at least 256 bits if
    /// it uses one of the signature algorithms of RFC 9980 (Sections
    /// 5.3.1 and 6.2.1); they satisfy our own policy.
    #[test]
    fn rfc9980_revoke() -> openpgp::Result<()> {
        use openpgp::packet::Tag;
        use crate::testdata::{
            rfc9980::VECTORS,
            signatures::{can_sign_using, expected_signers},
        };

        let mut tested = Vec::new();
        for v in VECTORS {
            let cert = Cert::from_bytes(v.tsk)?;
            let primary = cert.primary_key().key().clone()
                .parts_into_public();
            let algo = primary.pk_algo();
            if ! can_sign_using(algo) {
                eprintln!("{}: cannot sign using {}", v.section, algo);
                continue;
            }
            let pq = u8::from(algo) >= 30;
            let version = primary.version();
            let public = cert.clone().strip_secret_key_material();
            let ctx = ctx_with_tsk(&cert)?;
            let key = locate(ctx, &cert.fingerprint());

            // Exporting a revocation certificate.
            for hash in [None, Some("SHA1"), Some("SHA224"), Some("SHA384")] {
                let used = match hash {
                    None => HashAlgorithm::SHA512,
                    Some("SHA384") => HashAlgorithm::SHA384,
                    Some(_) if pq => HashAlgorithm::SHA256,
                    Some("SHA1") => HashAlgorithm::SHA1,
                    Some(_) => HashAlgorithm::SHA224,
                };
                if version == 6 && used == HashAlgorithm::SHA1 {
                    // Not a question of RFC 9980.
                    continue;
                }
                let what = format!("{} {:?}", v.section, hash);
                let (r, data) = export_revocation(key, hash, "compromised",
                                                  "lost it");
                assert_eq!(r, RNP_SUCCESS, "{}", what);
                let packets = parse_packets(&data);
                let sig = match &packets[..] {
                    [Packet::PublicKey(k), Packet::Signature(sig)]
                        if version == 6 =>
                    {
                        assert_eq!(k, &primary, "{}", what);
                        sig.clone()
                    },
                    [Packet::Signature(sig)] if version == 4 => sig.clone(),
                    p => panic!("{}: unexpected packets {:?}", what,
                                p.iter().map(|p| p.tag())
                                .collect::<Vec<Tag>>()),
                };
                assert_eq!(sig.version(), version, "{}", what);
                assert_eq!(sig.pk_algo(), algo, "{}", what);
                assert_eq!(sig.hash_algo(), used, "{}", what);
                crate::policy::check_signature(&sig)?;
                sig.clone().verify_primary_key_revocation(&primary, &primary)?;

                // Thunderbird can import it.
                if hash.is_none() {
                    let ctx2 = ctx_with_certs(&[&public]);
                    let (r, sigs) = import_signatures(ctx2, &data);
                    assert_eq!(r, RNP_SUCCESS, "{}", what);
                    assert_eq!(sigs.len(), 1, "{}", what);
                    assert_eq!(sigs[0].0, "new", "{}", what);
                    let key2 = locate(ctx2, &cert.fingerprint());
                    assert_revoked(key2, "compromised", b"lost it");
                    let r = unsafe { rnp_key_handle_destroy(key2) };
                    assert_eq!(r, RNP_SUCCESS);
                    let r = unsafe { rnp_ffi_destroy(ctx2) };
                    assert_eq!(r, RNP_SUCCESS);
                }
            }

            // Revoking the subkey, then the primary key.
            let subkey = cert.keys().subkeys().next().unwrap().key()
                .fingerprint();
            for (fp, hash) in [(&subkey, Some("SHA224")),
                               (&cert.fingerprint(), None)]
            {
                let what = format!("{} {} {:?}", v.section, fp, hash);
                let k = locate(ctx, fp);
                assert!(! is_revoked(k), "{}", what);
                assert_eq!(revoke(k, hash, "retired", "done"), RNP_SUCCESS,
                           "{}", what);
                let revs = stored_revocations(ctx, &cert.fingerprint(), fp);
                assert_eq!(revs.len(), 1, "{}", what);
                let sig = &revs[0];
                assert_eq!(sig.version(), version, "{}", what);
                assert_eq!(sig.pk_algo(), algo, "{}", what);
                assert_eq!(sig.hash_algo(), match hash {
                    None => HashAlgorithm::SHA512,
                    Some(_) if pq => HashAlgorithm::SHA256,
                    Some(_) => HashAlgorithm::SHA224,
                }, "{}", what);
                crate::policy::check_signature(sig)?;
                if fp == &subkey {
                    // Whether a subkey that the backend cannot use is
                    // reported as revoked is not a question here.
                    if cert.keys().subkeys().next().unwrap().key().pk_algo()
                        .is_supported()
                    {
                        assert_revoked(k, "retired", b"done");
                    }
                } else {
                    assert_revoked(k, "retired", b"done");
                }
                let r = unsafe { rnp_key_handle_destroy(k) };
                assert_eq!(r, RNP_SUCCESS);
            }

            let r = unsafe { rnp_key_handle_destroy(key) };
            assert_eq!(r, RNP_SUCCESS);
            let r = unsafe { rnp_ffi_destroy(ctx) };
            assert_eq!(r, RNP_SUCCESS);
            tested.push(u8::from(algo));
        }

        // Make sure that we tested what we meant to test.  A.1.1 and
        // A.2.1 have Ed25519 primary keys.
        eprintln!("revoked with: {:?}", tested);
        assert_eq!(tested.iter().filter(|a| **a == 27).count(), 2);
        if let Some(mut expected) = expected_signers() {
            expected.dedup();
            tested.dedup();
            assert_eq!(tested, expected);
        }
        Ok(())
    }

    /// A v4 primary key using one of the signature algorithms of RFC
    /// 9980 violates the key version binding (Section 3.5).  It does
    /// not make revocations: they would be v4 signatures, which RFC
    /// 9980 forbids (Sections 5.3.1 and 6.2.1).
    #[test]
    fn rfc9980_revoke_v4_key() -> openpgp::Result<()> {
        use crate::testdata::{
            key_version_binding::{
                FAST_SIGNATURE_ALGORITHMS,
                v4_cert_with_primary_key,
            },
            rfc9980::backend_has_rfc9980,
        };

        let mut tested = 0;
        for algo in FAST_SIGNATURE_ALGORITHMS {
            if ! algo.is_supported() {
                continue;
            }
            let cert = v4_cert_with_primary_key(algo)?;

            // Sequoia would make the signature.
            let mut signer = cert.primary_key().key().clone()
                .parts_into_secret()?.into_keypair()?;
            let sig = CertRevocationBuilder::new()
                .set_reason_for_revocation(ReasonForRevocation::Unspecified,
                                           b"")?
                .build(&mut signer, &cert, None)?;
            assert_eq!(sig.version(), 4);
            assert_eq!(sig.pk_algo(), algo);

            let ctx = ctx_with_tsk(&cert)?;
            let key = locate(ctx, &cert.fingerprint());
            let (r, data) = export_revocation(key, None, "no", "");
            assert_eq!(r, RNP_ERROR_NO_SUITABLE_KEY, "{}", algo);
            assert!(data.is_empty(), "{}", algo);
            assert_eq!(revoke(key, None, "no", ""),
                       RNP_ERROR_NO_SUITABLE_KEY, "{}", algo);
            assert!(stored_revocations(ctx, &cert.fingerprint(),
                                       &cert.fingerprint()).is_empty(),
                    "{}", algo);
            let r = unsafe { rnp_key_handle_destroy(key) };
            assert_eq!(r, RNP_SUCCESS);
            let r = unsafe { rnp_ffi_destroy(ctx) };
            assert_eq!(r, RNP_SUCCESS);
            tested += 1;
        }

        // Make sure that we tested what we meant to test.
        match backend_has_rfc9980() {
            Some(true) => assert_eq!(tested, FAST_SIGNATURE_ALGORITHMS.len()),
            Some(false) => assert_eq!(tested, 0),
            None => (),
        }
        Ok(())
    }

    /// A password-protected v6 key makes revocations through every
    /// handle Thunderbird can get for it, and asks for the password
    /// once.
    #[test]
    fn v6_revoke_protected() -> openpgp::Result<()> {
        use crate::op_verify::tests::{Passwords, password_cb};

        let userid = "Bob <bob@example.org>";
        let cert = protect_cheaply(v6_cert(userid), "bob's password");
        let ctx = new_ctx();
        let (status, _) = import_keys(
            ctx, &cert.as_tsk().to_vec()?,
            RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS);
        assert_eq!(status, RNP_SUCCESS);
        let mut passwords = Passwords { password: None, calls: 0 };
        let r = unsafe {
            crate::rnp_ffi_set_pass_provider(
                ctx, password_cb, &mut passwords as *mut _ as *mut c_void)
        };
        assert_eq!(r, RNP_SUCCESS);

        let handles = every_handle(ctx, &cert, userid);
        // The primary key's handles: exporting a revocation
        // certificate.
        for (how, fp, key) in handles.iter() {
            if fp != &cert.fingerprint() {
                continue;
            }
            passwords.password = Some("not bob's password");
            let (r, _) = export_revocation(*key, None, "no", "");
            assert_ne!(r, RNP_SUCCESS, "{}", how);

            passwords.password = Some("bob's password");
            passwords.calls = 0;
            let (r, data) = export_revocation(*key, None, "no", "");
            assert_eq!(r, RNP_SUCCESS, "{}", how);
            assert_eq!(passwords.calls, 1, "{}", how);
            assert_eq!(parse_packets(&data).len(), 2, "{}", how);
        }

        // The subkeys' handles through their primary key: revoking.
        for (how, fp, key) in handles.iter() {
            if *how != "subkey_at" {
                continue;
            }
            passwords.password = Some("not bob's password");
            assert_ne!(revoke(*key, None, "no", ""), RNP_SUCCESS, "{}", how);
            assert!(! is_revoked(*key), "{} {}", how, fp);

            passwords.password = Some("bob's password");
            passwords.calls = 0;
            assert_eq!(revoke(*key, None, "no", ""), RNP_SUCCESS, "{}", how);
            assert_eq!(passwords.calls, 1, "{}", how);
            assert!(is_revoked(*key), "{} {}", how, fp);
        }

        // And the primary key by user ID, with the right password.
        let (_, _, key) = handles.iter().find(|(how, _, _)| *how == "userid")
            .unwrap();
        passwords.calls = 0;
        assert_eq!(revoke(*key, None, "no", ""), RNP_SUCCESS);
        assert_eq!(passwords.calls, 1);
        assert!(is_revoked(*key));

        for (_, _, key) in handles {
            let r = unsafe { rnp_key_handle_destroy(key) };
            assert_eq!(r, RNP_SUCCESS);
        }
        let r = unsafe { rnp_ffi_destroy(ctx) };
        assert_eq!(r, RNP_SUCCESS);
        Ok(())
    }

    /// Returns the certificate in the context's keystore.
    fn stored_cert(ctx: *mut RnpContext, fp: &openpgp::Fingerprint) -> Cert {
        let ks = unsafe { &*ctx }.certs.read();
        let cert = ks.by_primary_fp(fp).unwrap();
        cert.clone()
    }

    /// Returns the signatures of the certificate in the context's
    /// keystore that `before` does not have.
    fn new_signatures(ctx: *mut RnpContext, before: &Cert) -> Vec<Signature> {
        let signatures = |cert: Cert| cert.into_packets()
            .filter_map(|p| match p {
                Packet::Signature(sig) => Some(sig),
                _ => None,
            })
            .collect::<Vec<_>>();
        let old = signatures(before.clone());
        signatures(stored_cert(ctx, &before.fingerprint())).into_iter()
            .filter(|sig| ! old.contains(sig))
            .collect()
    }

    /// Checks a self-signature made for a key of the given version:
    /// it has the version of the key (RFC 9580, Section 10.1.1),
    /// satisfies the rules of RFC 9980, Sections 5.3.1 and 6.2.1, and
    /// uses neither MD5, SHA-1 nor RIPEMD-160 (RFC 9980, Section 7.2,
    /// for subkey binding signatures).  Likewise its embedded
    /// signatures.
    fn check_self_signature(sig: &Signature, version: u8, what: &str) {
        for sig in std::iter::once(sig).chain(sig.embedded_signatures()) {
            assert_eq!(sig.version(), version, "{}", what);
            if let Err(e) = crate::policy::check_signature(sig) {
                panic!("{}: {}", what, e);
            }
            assert!(! [HashAlgorithm::MD5, HashAlgorithm::SHA1,
                       HashAlgorithm::RipeMD].contains(&sig.hash_algo()),
                    "{}: {}", what, sig.hash_algo());
        }
    }

    /// Changing the expiration of the keys of RFC 9980, Appendix A.
    ///
    /// The new signatures are made by the primary key, have its
    /// version (RFC 9580, Section 10.1.1), and satisfy RFC 9980,
    /// Sections 5.3.1, 6.2.1 and 7.2; with them, the keys expire as
    /// asked under the policy.
    #[test]
    fn rfc9980_set_expiration() -> openpgp::Result<()> {
        use crate::testdata::{
            rfc9980::VECTORS,
            signatures::{can_sign_using, expected_signers},
        };

        let mut tested = Vec::new();
        for v in VECTORS {
            let cert = Cert::from_bytes(v.tsk)?;
            let primary = cert.primary_key().key();
            let algo = primary.pk_algo();
            if ! can_sign_using(algo) {
                eprintln!("{}: cannot sign using {}", v.section, algo);
                continue;
            }
            let version = primary.version();
            let subkey = cert.keys().subkeys().next().unwrap().key().clone();
            let ctx = ctx_with_tsk(&cert)?;

            // The primary key: a direct key signature, and a binding
            // signature for the user ID.
            let what = format!("{} primary key", v.section);
            set_expiration(ctx, &cert.fingerprint(), 100 * DAY);
            let sigs = new_signatures(ctx, &cert);
            assert_eq!(sigs.len(), 2, "{}", what);
            assert_eq!(sigs.iter()
                       .filter(|s| s.typ() == SignatureType::DirectKey)
                       .count(), 1, "{}", what);
            assert_eq!(sigs.iter()
                       .filter(|s| s.typ() == SignatureType::PositiveCertification)
                       .count(), 1, "{}", what);
            for sig in &sigs {
                assert_eq!(sig.pk_algo(), algo, "{}", what);
                check_self_signature(sig, version, &what);
            }
            assert_eq!(get_expiration(ctx, &cert.fingerprint()), 100 * DAY,
                       "{}", what);

            // The subkey: a binding signature.
            let what = format!("{} subkey", v.section);
            let before = stored_cert(ctx, &cert.fingerprint());
            let key = locate(ctx, &subkey.fingerprint());
            let r = unsafe { rnp_key_set_expiration(key, 200 * DAY) };
            let r2 = unsafe { rnp_key_handle_destroy(key) };
            assert_eq!(r2, RNP_SUCCESS);
            // Only the primary key signs, so this does not depend on
            // whether the backend supports the subkey's algorithm.
            assert_eq!(r, RNP_SUCCESS, "{}", what);
            let sigs = new_signatures(ctx, &before);
            assert_eq!(sigs.len(), 1, "{}", what);
            assert_eq!(sigs[0].typ(), SignatureType::SubkeyBinding,
                       "{}", what);
            assert_eq!(sigs[0].pk_algo(), algo, "{}", what);
            assert_eq!(sigs[0].embedded_signatures().count(), 0, "{}", what);
            check_self_signature(&sigs[0], version, &what);
            assert_eq!(get_expiration(ctx, &subkey.fingerprint()), 200 * DAY,
                       "{}", what);
            assert_eq!(get_expiration(ctx, &cert.fingerprint()), 100 * DAY,
                       "{}", what);

            let r = unsafe { rnp_ffi_destroy(ctx) };
            assert_eq!(r, RNP_SUCCESS);
            tested.push(u8::from(algo));
        }

        // Make sure that we tested what we meant to test.  A.1.1 and
        // A.2.1 have Ed25519 primary keys.
        eprintln!("changed the expiration with: {:?}", tested);
        assert_eq!(tested.iter().filter(|a| **a == 27).count(), 2);
        if let Some(mut expected) = expected_signers() {
            expected.dedup();
            tested.dedup();
            assert_eq!(tested, expected);
        }
        Ok(())
    }

    /// A v6 signing subkey whose binding signature is made by a
    /// primary key using a classic algorithm, with SHA-224 or
    /// SHA-384, and whose primary key binding signature uses SHA-512.
    ///
    /// When the subkey's expiration changes, Sequoia makes its
    /// primary key binding signature with the hash algorithm of the
    /// binding signature.  If the subkey uses one of the signature
    /// algorithms of RFC 9980, SHA-224 is not allowed (Sections 5.3.1
    /// and 6.2.1): we use SHA-256, and the subkey stays valid.  For
    /// an Ed25519 subkey, and with SHA-384, the hash algorithm is
    /// that of the binding signature, as before.
    #[test]
    fn set_expiration_signing_subkey_backsig_hash() -> openpgp::Result<()> {
        use openpgp::packet::key::{Key6, SecretParts, SubordinateRole};
        use openpgp::types::KeyFlags;
        use crate::testdata::{
            key_version_binding::FAST_SIGNATURE_ALGORITHMS,
            rfc9980::backend_has_rfc9980,
            signatures::can_sign_using,
        };
        type K6 = Key6<SecretParts, SubordinateRole>;

        let mut tested = Vec::new();
        for algo in std::iter::once(PublicKeyAlgorithm::Ed25519)
            .chain(FAST_SIGNATURE_ALGORITHMS)
        {
            if ! can_sign_using(algo) {
                continue;
            }
            for binding_hash in [HashAlgorithm::SHA224, HashAlgorithm::SHA384] {
                let what = format!("{} {}", algo, binding_hash);
                let subkey: Key<SecretParts, SubordinateRole> = match algo {
                    PublicKeyAlgorithm::Ed25519 => K6::generate_ed25519()?,
                    PublicKeyAlgorithm::MLDSA65_Ed25519 =>
                        K6::generate_mldsa65_ed25519()?,
                    PublicKeyAlgorithm::MLDSA87_Ed448 =>
                        K6::generate_mldsa87_ed448()?,
                    PublicKeyAlgorithm::SLHDSA128f => K6::generate_slhdsa128f()?,
                    _ => unreachable!(),
                }.into();
                let (cert, _) = openpgp::cert::CertBuilder::new()
                    .set_profile(openpgp::Profile::RFC9580)?
                    .set_cipher_suite(openpgp::cert::CipherSuite::Cv25519)
                    .set_creation_time(
                        SystemTime::now() - Duration::new(DAY as u64, 0))
                    .add_userid("alice")
                    .generate()?;
                let primary = cert.primary_key().key();
                assert_eq!(primary.version(), 6);
                assert_eq!(primary.pk_algo(), PublicKeyAlgorithm::Ed25519);
                let mut primary_signer =
                    primary.clone().parts_into_secret()?.into_keypair()?;
                let mut subkey_signer = subkey.clone().into_keypair()?;
                let backsig =
                    SignatureBuilder::new(SignatureType::PrimaryKeyBinding)
                    .set_hash_algo(HashAlgorithm::SHA512)
                    .sign_primary_key_binding(&mut subkey_signer, primary,
                                              &subkey)?;
                let binding =
                    SignatureBuilder::new(SignatureType::SubkeyBinding)
                    .set_hash_algo(binding_hash)
                    .set_key_flags(KeyFlags::empty().set_signing())?
                    .set_embedded_signature(backsig)?
                    .sign_subkey_binding(&mut primary_signer, primary,
                                         &subkey)?;
                let cert = cert.insert_packets(
                    vec![Packet::from(subkey.clone()), binding.into()])?.0;
                let fp = subkey.fingerprint();

                let ctx = ctx_with_tsk(&cert)?;
                let key = locate(ctx, &fp);
                let state = KeyState::of(key);
                assert!(state.sign, "{}", what);
                assert_eq!(state.expiration, 0, "{}", what);
                let r = unsafe { rnp_key_handle_destroy(key) };
                assert_eq!(r, RNP_SUCCESS);

                set_expiration(ctx, &fp, 300 * DAY);
                let sigs = new_signatures(ctx, &cert);
                assert_eq!(sigs.len(), 1, "{}", what);
                let sig = &sigs[0];
                assert_eq!(sig.typ(), SignatureType::SubkeyBinding, "{}", what);
                check_self_signature(sig, 6, &what);
                let backsigs = sig.embedded_signatures().collect::<Vec<_>>();
                assert_eq!(backsigs.len(), 1, "{}", what);
                assert_eq!(backsigs[0].typ(), SignatureType::PrimaryKeyBinding,
                           "{}", what);
                assert_eq!(backsigs[0].pk_algo(), algo, "{}", what);
                // It is a new one, not the one of the old binding
                // signature, which used SHA-512.
                assert_eq!(backsigs[0].signature_creation_time(),
                           sig.signature_creation_time(), "{}", what);
                let expected = if algo != PublicKeyAlgorithm::Ed25519
                    && binding_hash == HashAlgorithm::SHA224
                {
                    HashAlgorithm::SHA256
                } else {
                    binding_hash
                };
                assert_eq!(backsigs[0].hash_algo(), expected, "{}", what);

                // The subkey is still for signing, and expires as asked.
                let key = locate(ctx, &fp);
                let state = KeyState::of(key);
                assert!(state.sign, "{}", what);
                assert_eq!(state.expiration, 300 * DAY, "{}", what);
                let r = unsafe { rnp_key_handle_destroy(key) };
                assert_eq!(r, RNP_SUCCESS);

                let r = unsafe { rnp_ffi_destroy(ctx) };
                assert_eq!(r, RNP_SUCCESS);
            }
            tested.push(algo);
        }

        // Make sure that we tested what we meant to test.
        eprintln!("tested: {:?}", tested);
        match backend_has_rfc9980() {
            Some(true) => assert_eq!(tested.len(), 4),
            Some(false) => assert_eq!(tested.len(), 1),
            None => assert!(! tested.is_empty()),
        }
        Ok(())
    }

    /// Keys that violate the key version binding of RFC 9980
    /// (Section 3.5) do not get new signatures.
    ///
    /// A v4 primary key using one of the algorithms of RFC 9980 makes
    /// none, and a v4 subkey using one of them other than
    /// ML-KEM-768+X25519 gets none.  We refuse before asking for a
    /// password.  A v4 ML-KEM-768+X25519 subkey, and a v6 subkey
    /// using any of them, get a binding signature of the primary
    /// key's version without MD5, SHA-1 or RIPEMD-160 (Section 7.2).
    ///
    /// The subkeys are not keys (see `dummy_public_key`) and their
    /// primary keys use a classic algorithm, so this part runs with
    /// every backend.  The primary keys using an algorithm of RFC
    /// 9980 require a backend that supports it to have a
    /// self-signature, otherwise they have none.
    #[test]
    fn set_expiration_key_version_binding() -> openpgp::Result<()> {
        use crate::op_verify::tests::{Passwords, password_cb};
        use crate::policy::check_key_version_binding;
        use crate::testdata::{
            key_version_binding::{
                ALGORITHMS,
                FAST_SIGNATURE_ALGORITHMS,
                tsk_with_subkey,
                v4_cert_with_primary_key,
                v4_primary_key_without_signature,
            },
            rfc9980::backend_has_rfc9980,
        };
        const RNP_ERROR_NO_SUITABLE_KEY: u32 =
            crate::error::RNP_ERROR_NO_SUITABLE_KEY.as_u32();

        // Subkeys.
        let mut accepted = Vec::new();
        for version in [4, 6] {
            for algo in ALGORITHMS {
                let what = format!("v{} {}", version, algo);
                let (cert, fp) = tsk_with_subkey(version, algo)?;
                let ctx = ctx_with_tsk(&cert)?;
                let key = locate(ctx, &fp);
                let r = unsafe { rnp_key_set_expiration(key, 200 * DAY) };
                let r2 = unsafe { rnp_key_handle_destroy(key) };
                assert_eq!(r2, RNP_SUCCESS);
                let sigs = new_signatures(ctx, &cert);
                if check_key_version_binding(version, algo, false).is_ok() {
                    assert_eq!(r, RNP_SUCCESS, "{}", what);
                    assert_eq!(sigs.len(), 1, "{}", what);
                    assert_eq!(sigs[0].typ(), SignatureType::SubkeyBinding,
                               "{}", what);
                    check_self_signature(&sigs[0], version, &what);
                    let subkey = cert.keys().subkeys().next().unwrap().key()
                        .clone();
                    sigs[0].clone().verify_subkey_binding(
                        cert.primary_key().key(), cert.primary_key().key(),
                        &subkey)?;
                    assert_eq!(get_expiration(ctx, &fp), 200 * DAY,
                               "{}", what);
                    accepted.push((version, u8::from(algo)));
                } else {
                    assert_eq!(r, RNP_ERROR_NO_SUITABLE_KEY, "{}", what);
                    assert!(sigs.is_empty(), "{}", what);
                }
                let r = unsafe { rnp_ffi_destroy(ctx) };
                assert_eq!(r, RNP_SUCCESS);
            }
        }
        assert_eq!(accepted, [(4, 35), (6, 30), (6, 31), (6, 32), (6, 33),
                              (6, 34), (6, 35), (6, 36)]);

        // Primary keys without a self-signature, with every backend.
        for algo in ALGORITHMS {
            let cert = v4_primary_key_without_signature(algo)?;
            let ctx = ctx_with_certs(&[&cert]);
            let key = locate(ctx, &cert.fingerprint());
            let r = unsafe { rnp_key_set_expiration(key, 100 * DAY) };
            assert_eq!(r, RNP_ERROR_NO_SUITABLE_KEY, "{}", algo);
            let r = unsafe { rnp_key_handle_destroy(key) };
            assert_eq!(r, RNP_SUCCESS);
            let r = unsafe { rnp_ffi_destroy(ctx) };
            assert_eq!(r, RNP_SUCCESS);
        }

        // Protected primary keys with a self-signature.
        let mut tested = 0;
        for algo in FAST_SIGNATURE_ALGORITHMS {
            if ! algo.is_supported() {
                continue;
            }
            let cert = protect_cheaply(v4_cert_with_primary_key(algo)?,
                                       "password");
            let ctx = ctx_with_tsk(&cert)?;
            let mut passwords =
                Passwords { password: Some("password"), calls: 0 };
            let r = unsafe {
                crate::rnp_ffi_set_pass_provider(
                    ctx, password_cb, &mut passwords as *mut _ as *mut c_void)
            };
            assert_eq!(r, RNP_SUCCESS);
            let key = locate(ctx, &cert.fingerprint());
            let r = unsafe { rnp_key_set_expiration(key, 100 * DAY) };
            assert_eq!(r, RNP_ERROR_NO_SUITABLE_KEY, "{}", algo);
            assert_eq!(passwords.calls, 0, "{}", algo);
            assert!(new_signatures(ctx, &cert).is_empty(), "{}", algo);
            let r = unsafe { rnp_key_handle_destroy(key) };
            assert_eq!(r, RNP_SUCCESS);
            let r = unsafe { rnp_ffi_destroy(ctx) };
            assert_eq!(r, RNP_SUCCESS);
            tested += 1;
        }

        // Make sure that we tested what we meant to test.
        match backend_has_rfc9980() {
            Some(true) => assert_eq!(tested, FAST_SIGNATURE_ALGORITHMS.len()),
            Some(false) => assert_eq!(tested, 0),
            None => (),
        }
        Ok(())
    }

    /// Exports a certificate like Thunderbird's
    /// `export_pubkey_strip_sigs_uids`: the public certificate is
    /// imported into a new context, found by its key ID, stripped of
    /// its user IDs unless they are to be kept, and of the
    /// signatures that are not self-signatures, and exported.
    /// Returns `None` if the first export is empty.
    fn export_like_thunderbird(ctx: *mut RnpContext, cert: &Cert,
                               keep_userids: bool)
                               -> Option<Vec<u8>>
    {
        use crate::userid::rnp_uid_handle_destroy;

        let flags = RNP_KEY_EXPORT_SUBKEYS | RNP_KEY_EXPORT_PUBLIC;
        let key = locate(ctx, &cert.fingerprint());
        let exported = export_key(key, flags);
        let r = unsafe { rnp_key_handle_destroy(key) };
        assert_eq!(r, RNP_SUCCESS);

        if exported.is_empty() {
            return None;
        }

        let temp = new_ctx();
        let (r, _) = import_keys(temp, &exported, RNP_LOAD_SAVE_PUBLIC_KEYS);
        assert_eq!(r, RNP_SUCCESS);
        let key = locate_by(temp, "keyid", &format!("{:X}", cert.keyid()));
        assert!(! key.is_null());
        if ! keep_userids {
            let mut count: size_t = 0;
            let r = unsafe { rnp_key_get_uid_count(key, &mut count) };
            assert_eq!(r, RNP_SUCCESS);
            for i in (0..count).rev() {
                let mut uid: *mut RnpUserID = std::ptr::null_mut();
                let r = unsafe { rnp_key_get_uid_handle_at(key, i, &mut uid) };
                assert_eq!(r, RNP_SUCCESS);
                let r = unsafe { rnp_uid_remove(key, uid) };
                assert_eq!(r, RNP_SUCCESS);
                let r = unsafe { rnp_uid_handle_destroy(uid) };
                assert_eq!(r, RNP_SUCCESS);
            }
        }
        remove_non_self_signatures(key);
        let result = export_key(key, flags);
        let r = unsafe { rnp_key_handle_destroy(key) };
        assert_eq!(r, RNP_SUCCESS);
        let r = unsafe { rnp_ffi_destroy(temp) };
        assert_eq!(r, RNP_SUCCESS);
        Some(result)
    }

    /// Thunderbird's export without the signatures of others, and
    /// optionally without user IDs, of the certificates of RFC 9980,
    /// Appendix A, certified by a third party.
    ///
    /// `rnp_uid_remove` and `rnp_key_remove_signatures` leave the
    /// keys and their self-signatures as they are.  A v6 certificate
    /// without user IDs is still valid: its direct key signature is
    /// what RFC 9580 requires of it (Section 10.1.1).  The v4
    /// certificate of A.2.1 has no direct key signature: without user
    /// IDs, it is not exported, like a classic v4 certificate without
    /// one.
    #[test]
    fn rfc9980_export_without_others_signatures() -> openpgp::Result<()> {
        use openpgp::cert::{CertBuilder, CipherSuite};
        use crate::testdata::rfc9980::VECTORS;

        let certifier = CertBuilder::new()
            .set_cipher_suite(CipherSuite::Cv25519)
            .add_userid("certifier")
            .generate()?.0;
        let mut signer = certifier.primary_key().key().clone()
            .parts_into_secret()?.into_keypair()?;
        let mut certify = |cert: &Cert| -> openpgp::Result<Cert> {
            let userid = cert.userids().next().unwrap().userid().clone();
            let sig = userid.certify(&mut signer, cert,
                                     SignatureType::GenericCertification,
                                     None, None)?;
            let cert = cert.clone().insert_packets(
                vec![Packet::from(userid), sig.into()])?.0;
            assert_eq!(cert.userids().next().unwrap().certifications().count(),
                       1);
            Ok(cert)
        };

        // What becomes of a classic v4 certificate without user IDs
        // that, like that of A.2.1, has no direct key signature.
        let classic = CertBuilder::new()
            .set_cipher_suite(CipherSuite::Cv25519)
            .add_userid("classic")
            .add_transport_encryption_subkey()
            .generate()?.0.strip_secret_key_material();
        let classic = Cert::from_packets(classic.into_packets().filter(|p| {
            ! matches!(p, Packet::Signature(sig)
                       if sig.typ() == SignatureType::DirectKey)
        }))?;
        assert_eq!(classic.primary_key().self_signatures().count(), 0);
        let a21 = VECTORS.iter().find(|v| v.section == "A.2.1").unwrap();
        assert_eq!(a21.cert().primary_key().self_signatures().count(), 0);
        let classic_exported = {
            let ctx = ctx_with_certs(&[&classic]);
            let data = export_like_thunderbird(ctx, &classic, false).unwrap();
            let r = unsafe { rnp_ffi_destroy(ctx) };
            assert_eq!(r, RNP_SUCCESS);
            ! data.is_empty()
        };

        let certifier_public = certifier.clone().strip_secret_key_material();
        for v in VECTORS {
            let original = v.cert();
            let cert = certify(&original)?;
            let ctx = ctx_with_certs(&[&cert, &certifier_public]);
            assert_eq!(stored_cert(ctx, &cert.fingerprint()).userids().next()
                       .unwrap().certifications().count(), 1);
            for keep_userids in [true, false] {
                let what = format!("{} keep user IDs: {}", v.section,
                                   keep_userids);
                let data = if let Some(data) =
                    export_like_thunderbird(ctx, &cert, keep_userids)
                {
                    data
                } else {
                    // A certificate whose self-signatures the backend
                    // cannot verify is not exported, see rfc9980_export.
                    assert!(! can_verify(v), "{}", what);
                    continue;
                };

                // The certificate as it was, without the
                // certification, and without user IDs unless they are
                // kept.
                let expected = original.clone()
                    .retain_userids(|_| keep_userids)
                    .into_packets()
                    .collect::<Vec<_>>();
                if v.version == 4 && ! keep_userids {
                    // A v4 certificate without user IDs and without a
                    // direct key signature is not exported, like a
                    // classic one, see below.
                    assert!(data.is_empty(), "{}", what);
                    assert!(! classic_exported, "{}", what);
                    continue;
                }
                assert_eq!(parse_packets(&data), expected, "{}", what);

                // What Thunderbird sees when it imports it.
                let ctx2 = new_ctx();
                let (r, _) = import_keys(ctx2, &data,
                                         RNP_LOAD_SAVE_PUBLIC_KEYS);
                assert_eq!(r, RNP_SUCCESS, "{}", what);
                let key = locate(ctx2, &cert.fingerprint());
                let state = KeyState::of(key);
                let r = unsafe { rnp_key_handle_destroy(key) };
                assert_eq!(r, RNP_SUCCESS);
                let r = unsafe { rnp_ffi_destroy(ctx2) };
                assert_eq!(r, RNP_SUCCESS);
                assert!(! state.revoked, "{}", what);
                assert_eq!(state.valid_till, u32::MAX as u64, "{}", what);
                assert!(state.certify, "{}", what);
                assert_eq!(state.primary_uid.is_some(), keep_userids,
                           "{}", what);
            }
            let r = unsafe { rnp_ffi_destroy(ctx) };
            assert_eq!(r, RNP_SUCCESS);
        }
        Ok(())
    }
}
