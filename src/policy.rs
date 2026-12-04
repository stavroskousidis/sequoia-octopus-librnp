//! The policy that we apply to certificates, keys, signatures, and
//! messages.
//!
//! This is Sequoia's [`StandardPolicy`], configured from the system's
//! crypto policy and by `rnp_add_security_rule`, plus the rules of
//! RFC 9980 that are neither cryptography nor encoding, and that
//! `sequoia-openpgp` therefore does not enforce.  Currently, these
//! are the key version binding, the signature version binding, the
//! minimum digest size of signatures, and the symmetric algorithms
//! allowed in a v3 PKESK packet.
//!
//! Sequoia asks the policy about a PKESK packet and about the
//! symmetric algorithm of the message, but never about the two
//! together.  We check the last rule where we decrypt a PKESK packet,
//! see `check_pkesk_symmetric_algorithm`.
//!
//! A key that violates a rule is treated like any other key that the
//! policy rejects: it is kept in the keyring, it is listed, and it is
//! not used where the policy is asked.  That is when we report a
//! key's state, select recipients, verify signatures, and decrypt.
//!
//! A signature that violates a rule is treated like any other
//! signature that the policy rejects: it is reported as invalid, and
//! a self-signature or a binding signature is not used to validate
//! a certificate.
//!
//! Note: `rnp_signature_is_valid` does not ask the policy about the
//! signatures of a certificate, it reports what Sequoia verified.  It
//! applies the rules for signatures nevertheless, see
//! `check_signature`.
//!
//! Where we want to say something about a certificate that the policy
//! rejects, for instance to display its user IDs, we use the
//! [`RelaxedPolicy`].  It accepts whatever is cryptographically
//! valid, but it applies the rules for signatures, too.
//!
//! Before a secret key is decrypted using a password, the policy is
//! asked about its S2K, see `RnpContext::decrypt_secret_in_place`.
//! The standard policy refuses Argon2 parameters that make deriving a
//! key unreasonably costly.
//!
//! Note: we do not ask the policy before we sign.  Like for any other
//! key that the policy rejects, the caller is expected to check that
//! the key allows signing before it uses the key.  What we sign must
//! satisfy the rules for signatures nevertheless, so the signing
//! functions refuse a key that violates the key version binding (it
//! would make v4 signatures), and they choose the hash algorithm
//! using `signing_hash_algo`.

use sequoia_openpgp as openpgp;
use openpgp::{
    Error,
    Packet,
    Result,
    cert::prelude::*,
    crypto::S2K,
    packet::{
        Signature,
        key::PublicParts,
    },
    policy::{
        HashAlgoSecurity,
        Policy,
        S2KContext,
        StandardPolicy,
    },
    types::{
        AEADAlgorithm,
        HashAlgorithm,
        PublicKeyAlgorithm,
        SymmetricAlgorithm,
    },
};

/// The policy of a context.
///
/// This type does not dereference to the [`StandardPolicy`] that it
/// wraps, so that it cannot be handed to Sequoia in place of this
/// policy by accident.
#[derive(Clone, Debug, Default)]
pub struct OctopusPolicy {
    standard: StandardPolicy<'static>,
}

impl From<StandardPolicy<'static>> for OctopusPolicy {
    fn from(standard: StandardPolicy<'static>) -> Self {
        OctopusPolicy { standard }
    }
}

impl OctopusPolicy {
    /// Returns the standard policy for inspecting its cutoff times.
    ///
    /// Do not use the result to validate anything.
    pub fn standard(&self) -> &StandardPolicy<'static> {
        &self.standard
    }

    /// Returns the standard policy for changing its cutoff times.
    pub fn standard_mut(&mut self) -> &mut StandardPolicy<'static> {
        &mut self.standard
    }
}

/// Checks the key version binding of RFC 9980.
///
/// The algorithms of RFC 9980 are to be used only in v6 (and newer)
/// keys, with the single exception of ML-KEM-768+X25519, which is
/// also allowed in v4 encryption subkeys (RFC 9980, Section 3.5, and
/// for the individual algorithms Sections 4.3.2, 5.3.2, and 6.2.2).
///
/// This does not constrain any other algorithm, known or unknown.
pub fn check_key_version_binding(version: u8,
                                 algo: PublicKeyAlgorithm,
                                 primary: bool)
                                 -> Result<()>
{
    use PublicKeyAlgorithm::*;

    let ok = match algo {
        // RFC 9980, Sections 5.3.2 and 6.2.2.
        MLDSA65_Ed25519 | MLDSA87_Ed448
            | SLHDSA128s | SLHDSA128f | SLHDSA256s => version >= 6,

        // RFC 9980, Section 4.3.2.
        MLKEM1024_X448 => version >= 6,

        // RFC 9980, Sections 3.5 and 4.3.2.  ML-KEM-768+X25519 is
        // allowed in v4 keys, but only in encryption subkeys.
        MLKEM768_X25519 => version >= 6 || (version == 4 && ! primary),

        _ => true,
    };

    if ok {
        Ok(())
    } else {
        Err(Error::PolicyViolation(
            format!("{} (algorithm ID {}) in a v{} {} \
                     (RFC 9980, Section 3.5)",
                    algo, u8::from(algo), version,
                    if primary { "primary key" } else { "subkey" }),
            None).into())
    }
}

/// Checks the signature version binding of RFC 9980.
///
/// The ML-DSA composites are to be used only with v6 (and newer)
/// signatures (RFC 9980, Section 5.3.1), and SLH-DSA is to be used
/// only with v6 signatures (RFC 9980, Section 6.2.1).
///
/// This does not constrain any other algorithm, known or unknown.
pub fn check_signature_version(version: u8, pk_algo: PublicKeyAlgorithm)
                               -> Result<()>
{
    use PublicKeyAlgorithm::*;

    let (ok, section) = match pk_algo {
        MLDSA65_Ed25519 | MLDSA87_Ed448 => (version >= 6, "5.3.1"),
        SLHDSA128s | SLHDSA128f | SLHDSA256s => (version == 6, "6.2.1"),
        _ => return Ok(()),
    };

    if ok {
        Ok(())
    } else {
        Err(Error::PolicyViolation(
            format!("v{} signature using {} (RFC 9980, Section {})",
                    version, pk_algo, section),
            None).into())
    }
}

/// Checks the minimum digest size of RFC 9980.
///
/// A signature using one of the signature algorithms of RFC 9980 must
/// use a hash algorithm with a digest size of at least 256 bits, and
/// a verifying implementation must reject a signature that uses a
/// hash algorithm with a smaller digest size (RFC 9980, Section 5.3.1
/// for the ML-DSA composites, and Section 6.2.1 for SLH-DSA).
///
/// This does not constrain any other algorithm, known or unknown.
pub fn check_digest_size(pk_algo: PublicKeyAlgorithm,
                         hash_algo: HashAlgorithm)
                         -> Result<()>
{
    use PublicKeyAlgorithm::*;

    let section = match pk_algo {
        MLDSA65_Ed25519 | MLDSA87_Ed448 => "5.3.1",
        SLHDSA128s | SLHDSA128f | SLHDSA256s => "6.2.1",
        _ => return Ok(()),
    };

    // We do not know the digest size of a hash algorithm that we do
    // not know, so it does not satisfy the rule.
    match hash_algo.digest_size() {
        Ok(octets) if octets * 8 >= 256 => Ok(()),
        _ => Err(Error::PolicyViolation(
            format!("{} signature using {} (RFC 9980, Section {})",
                    pk_algo, hash_algo, section),
            None).into()),
    }
}

/// Returns the hash algorithm to make signatures with.
///
/// `requested` is the hash algorithm that the caller asked for, and
/// `pk_algos` are the algorithms of the signing keys.  If `requested`
/// does not satisfy the minimum digest size of RFC 9980 for one of
/// them (see [`check_digest_size`]), we use SHA-256 instead, like
/// RNP does.  Sequoia's signer uses one hash algorithm for all
/// signatures, so then all signatures use SHA-256.
///
/// If no signing key uses one of the signature algorithms of RFC
/// 9980, this returns `requested`.
pub fn signing_hash_algo<I>(requested: HashAlgorithm, pk_algos: I)
                            -> HashAlgorithm
where
    I: IntoIterator<Item = PublicKeyAlgorithm>,
{
    if pk_algos.into_iter()
        .all(|pk_algo| check_digest_size(pk_algo, requested).is_ok())
    {
        requested
    } else {
        HashAlgorithm::SHA256
    }
}

/// Checks the symmetric algorithm of a v3 PKESK packet of RFC 9980.
///
/// With a v3 PKESK packet for one of the ML-KEM composites, the
/// symmetric algorithm must be AES-128, AES-192, or AES-256 (RFC
/// 9980, Section 4.3.1).  `sym_algo` is the symmetric algorithm that
/// the packet names; a v6 PKESK packet names none, and the rule does
/// not apply to it.
///
/// This does not constrain any other algorithm, known or unknown.
pub fn check_pkesk_symmetric_algorithm(version: u8,
                                       pk_algo: PublicKeyAlgorithm,
                                       sym_algo: Option<SymmetricAlgorithm>)
                                       -> Result<()>
{
    use PublicKeyAlgorithm::*;
    use SymmetricAlgorithm::*;

    match pk_algo {
        MLKEM768_X25519 | MLKEM1024_X448 if version == 3 => (),
        _ => return Ok(()),
    }

    match sym_algo {
        Some(AES128) | Some(AES192) | Some(AES256) => Ok(()),
        _ => Err(Error::PolicyViolation(
            format!("v3 PKESK packet using {} with {} \
                     (RFC 9980, Section 4.3.1)",
                    pk_algo,
                    sym_algo.map(|a| a.to_string())
                        .unwrap_or_else(|| "no symmetric algorithm".into())),
            None).into()),
    }
}

/// Checks the rules of RFC 9980 for signatures: the signature version
/// binding, and the minimum digest size.
///
/// The policy checks them.  They are a function of their own for
/// `rnp_signature_is_valid`, which reports whether Sequoia verified a
/// signature of a certificate without asking the policy.
pub fn check_signature(sig: &Signature) -> Result<()> {
    check_signature_version(sig.version(), sig.pk_algo())?;
    check_digest_size(sig.pk_algo(), sig.hash_algo())
}

impl Policy for OctopusPolicy {
    fn signature(&self, sig: &Signature, sec: HashAlgoSecurity)
                 -> Result<()>
    {
        check_signature(sig)?;
        self.standard.signature(sig, sec)
    }

    fn key(&self, ka: &ValidErasedKeyAmalgamation<PublicParts>)
           -> Result<()>
    {
        check_key_version_binding(
            ka.key().version(), ka.key().pk_algo(), ka.primary())?;
        self.standard.key(ka)
    }

    fn symmetric_algorithm(&self, algo: SymmetricAlgorithm) -> Result<()> {
        self.standard.symmetric_algorithm(algo)
    }

    fn aead_algorithm(&self, algo: AEADAlgorithm) -> Result<()> {
        self.standard.aead_algorithm(algo)
    }

    fn packet(&self, packet: &Packet) -> Result<()> {
        self.standard.packet(packet)
    }

    fn s2k(&self, s2k: &S2K, context: S2KContext) -> Result<()> {
        self.standard.s2k(s2k, context)
    }
}

/// The policy for looking at certificates that the policy of the
/// context rejects.
///
/// Some functions report properties of a certificate even if the
/// policy rejects it, so that it can be displayed: its user IDs, and
/// whether it has ever been valid.  They used to fall back to
/// Sequoia's [`NullPolicy`](openpgp::policy::NullPolicy), and now
/// fall back to this policy.  It also accepts everything, with one
/// exception: it rejects the signatures that violate the rules of RFC
/// 9980, see [`check_signature`], because a verifying implementation
/// must reject them.  Hence, a certificate is not valid under this
/// policy if it depends on such a signature.  (It does not override
/// [`Policy::s2k`], which rejects every S2K by default: it is not
/// used to decrypt secret key material.)
///
/// Do not use this policy to decide whether something can be used.
#[derive(Clone, Debug, Default)]
pub struct RelaxedPolicy(());

/// The relaxed policy.
pub const RELAXED: &RelaxedPolicy = &RelaxedPolicy(());

impl Policy for RelaxedPolicy {
    fn signature(&self, sig: &Signature, _sec: HashAlgoSecurity)
                 -> Result<()>
    {
        check_signature(sig)
    }

    fn key(&self, _ka: &ValidErasedKeyAmalgamation<PublicParts>)
           -> Result<()>
    {
        Ok(())
    }

    fn symmetric_algorithm(&self, _algo: SymmetricAlgorithm) -> Result<()> {
        Ok(())
    }

    fn aead_algorithm(&self, _algo: AEADAlgorithm) -> Result<()> {
        Ok(())
    }

    fn packet(&self, _packet: &Packet) -> Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::NP;
    use crate::testdata::key_version_binding::*;
    use crate::testdata::rfc9980;

    /// What RFC 9980 says about each algorithm, key version, and
    /// role.
    #[test]
    fn key_version_binding() {
        use PublicKeyAlgorithm::*;

        // Returns whether the key version binding is satisfied.
        let ok = |version, algo, primary| {
            check_key_version_binding(version, algo, primary).is_ok()
        };

        // RFC 9980, Sections 5.3.2 and 6.2.2: "MUST be used only with
        // v6 keys [...] or newer versions", and Section 4.3.2 for
        // ML-KEM-1024+X448.
        for algo in [MLDSA65_Ed25519, MLDSA87_Ed448,
                     SLHDSA128s, SLHDSA128f, SLHDSA256s,
                     MLKEM1024_X448]
        {
            for primary in [true, false] {
                for version in [2, 3, 4, 5] {
                    assert!(! ok(version, algo, primary),
                            "v{} {}, primary: {}", version, algo, primary);
                }
                for version in [6, 7] {
                    assert!(ok(version, algo, primary),
                            "v{} {}, primary: {}", version, algo, primary);
                }
            }
        }

        // RFC 9980, Section 4.3.2: "MUST be used only with v4 or v6
        // keys [...] or newer versions", and Section 3.5: in v4 keys
        // only in "encryption-capable subkeys".
        for version in [2, 3, 5] {
            assert!(! ok(version, MLKEM768_X25519, true));
            assert!(! ok(version, MLKEM768_X25519, false));
        }
        assert!(! ok(4, MLKEM768_X25519, true));
        assert!(ok(4, MLKEM768_X25519, false));
        for version in [6, 7] {
            assert!(ok(version, MLKEM768_X25519, true));
            assert!(ok(version, MLKEM768_X25519, false));
        }

        // These are the algorithms of RFC 9980, and no others.
        for id in 0..=255 {
            let algo = PublicKeyAlgorithm::from(id);
            let rfc9980 = (30..=36).contains(&id);
            assert_eq!(ALGORITHMS.contains(&algo), rfc9980, "{}", id);

            // The rule says nothing about any other algorithm,
            // including those that we do not know.
            if ! rfc9980 {
                for version in [2, 3, 4, 5, 6, 7] {
                    assert!(ok(version, algo, true), "v{} {}", version, id);
                    assert!(ok(version, algo, false), "v{} {}", version, id);
                }
            }
        }
    }

    /// What RFC 9980, Section 4.3.1 says about the symmetric
    /// algorithm of a PKESK packet.
    #[test]
    fn pkesk_symmetric_algorithm() {
        use PublicKeyAlgorithm::*;
        use SymmetricAlgorithm::*;

        let ok = |version, pk_algo, sym_algo| {
            check_pkesk_symmetric_algorithm(version, pk_algo, sym_algo)
                .is_ok()
        };

        let mut sym_algos = (0..=255)
            .map(|id| Some(SymmetricAlgorithm::from(id)))
            .collect::<Vec<_>>();
        sym_algos.push(None);

        for id in 0..=255 {
            let pk_algo = PublicKeyAlgorithm::from(id);
            for version in [2, 3, 4, 5, 6, 7] {
                for &sym_algo in &sym_algos {
                    // "In the case of v3 PKESK packets for ML-KEM
                    // composite schemes, the symmetric algorithm used
                    // MUST be AES-128, AES-192 or AES-256 (algorithm
                    // IDs 7, 8, or 9)."
                    let expected = ! (version == 3 && (id == 35 || id == 36))
                        || matches!(sym_algo.map(u8::from),
                                    Some(7) | Some(8) | Some(9));
                    assert_eq!(ok(version, pk_algo, sym_algo), expected,
                               "v{} PKESK, {}, {:?}",
                               version, id, sym_algo);
                }
            }
        }

        // Spot checks with names.
        assert!(ok(3, MLKEM768_X25519, Some(AES256)));
        assert!(! ok(3, MLKEM768_X25519, Some(Camellia256)));
        assert!(! ok(3, MLKEM1024_X448, Some(Twofish)));
        assert!(! ok(3, MLKEM1024_X448, None));
        assert!(ok(6, MLKEM1024_X448, None));
        assert!(ok(3, X25519, Some(Camellia256)));
        assert!(ok(3, ECDH, Some(Twofish)));

        let e = check_pkesk_symmetric_algorithm(
            3, MLKEM768_X25519, Some(Twofish)).unwrap_err();
        assert!(matches!(e.downcast_ref::<Error>(),
                         Some(Error::PolicyViolation(_, None))));
        let e = e.to_string();
        assert!(e.contains("v3 PKESK packet using ML-KEM-768+X25519 with \
                            Twofish (RFC 9980, Section 4.3.1)"),
                "{}", e);
    }

    /// The error names what is wrong.
    #[test]
    fn key_version_binding_error() {
        let e = check_key_version_binding(
            4, PublicKeyAlgorithm::MLKEM768_X25519, true).unwrap_err();
        assert!(matches!(e.downcast_ref::<Error>(),
                         Some(Error::PolicyViolation(_, None))));
        let e = e.to_string();
        assert!(e.contains("(algorithm ID 35) in a v4 primary key \
                            (RFC 9980, Section 3.5)"),
                "{}", e);

        let e = check_key_version_binding(
            4, PublicKeyAlgorithm::SLHDSA256s, false).unwrap_err()
            .to_string();
        assert!(e.contains("(algorithm ID 34) in a v4 subkey \
                            (RFC 9980, Section 3.5)"),
                "{}", e);
    }

    /// The sample keys of RFC 9980, Appendix A satisfy the key
    /// version binding.  A.2 is the v4 certificate with a
    /// ML-KEM-768+X25519 subkey.
    #[test]
    fn key_version_binding_rfc9980_vectors() {
        let mut v4 = 0;
        for v in rfc9980::VECTORS {
            let cert = v.cert();
            assert_eq!(cert.keys().count(), 2, "{}", v.section);
            for (i, ka) in cert.keys().enumerate() {
                if ka.key().version() == 4 {
                    v4 += 1;
                }
                assert!(check_key_version_binding(
                    ka.key().version(), ka.key().pk_algo(), i == 0).is_ok(),
                        "{}", v.section);
            }
        }
        assert_eq!(v4, 2);
    }

    /// The policy rejects subkeys that violate the key version
    /// binding, and only those.
    #[test]
    fn policy_checks_subkeys() -> Result<()> {
        let p = &OctopusPolicy::default();

        for version in [4, 6] {
            for algo in ALGORITHMS {
                let (cert, fp) = cert_with_subkey(version, algo)?;
                let allowed = version == 6
                    || algo == PublicKeyAlgorithm::MLKEM768_X25519;

                // The binding signature is valid, and is made by a
                // key that every backend supports.
                let np = cert.with_policy(NP, None)?;
                assert_eq!(np.keys().count(), 2);
                let ka = np.keys().subkeys().next().unwrap();
                assert_eq!(ka.key().fingerprint(), fp);
                assert_eq!(ka.key().version(), version);
                assert_eq!(ka.key().pk_algo(), algo);

                // Ask the policy.
                let ka = np.keys().nth(1).unwrap();
                assert!(! ka.primary());
                assert_eq!(p.key(&ka).is_ok(), allowed,
                           "v{} {}", version, algo);
                let ka = np.keys().nth(0).unwrap();
                assert!(ka.primary());
                assert!(p.key(&ka).is_ok(), "v{} {}", version, algo);

                // Ask Sequoia, which asks the policy.  The
                // certificate is valid either way.
                let vc = cert.with_policy(p, None)?;
                assert_eq!(vc.keys().count(), if allowed { 2 } else { 1 },
                           "v{} {}", version, algo);
                assert_eq!(vc.keys().subkeys().count(),
                           if allowed { 1 } else { 0 },
                           "v{} {}", version, algo);
                assert_eq!(vc.keys().for_transport_encryption().count(),
                           if allowed && is_kem(algo) { 1 } else { 0 },
                           "v{} {}", version, algo);
                assert_eq!(
                    cert.keys().subkeys().next().unwrap()
                        .with_policy(p, None).is_ok(),
                    allowed, "v{} {}", version, algo);
            }
        }
        Ok(())
    }

    /// The policy rejects v4 primary keys using the signature
    /// algorithms of RFC 9980 even if the certificate's
    /// self-signature is valid.
    ///
    /// Making such a certificate requires a cryptographic backend
    /// that supports the algorithm.  With the other backends, this
    /// only tests that we cannot make one.
    #[test]
    fn policy_checks_primary_keys() -> Result<()> {
        let p = &OctopusPolicy::default();

        let mut tested = 0;
        for algo in FAST_SIGNATURE_ALGORITHMS {
            if ! algo.is_supported() {
                // We cannot make, or verify, a self-signature.
                assert!(v4_cert_with_primary_key(algo).is_err());
                eprintln!("{} is not supported by the cryptographic \
                           backend, not testing a valid v4 certificate",
                          algo);
                continue;
            }

            let cert = v4_cert_with_primary_key(algo)?;
            assert_eq!(cert.primary_key().key().pk_algo(), algo);

            // The self-signature is valid, ...
            let np = cert.with_policy(NP, None)?;
            assert_eq!(np.userids().count(), 1);
            // ... the policy rejects the key, ...
            let ka = np.keys().nth(0).unwrap();
            assert!(ka.primary());
            assert!(p.key(&ka).is_err(), "{}", algo);
            // ... and so the certificate is not valid.  A v4 key
            // makes v4 signatures, so the policy also rejects the
            // self-signature, and that is what Sequoia reports.
            let e = cert.with_policy(p, None).unwrap_err();
            assert!(format!("{:?}", e).contains(
                &format!("v4 signature using {} (RFC 9980, Section ", algo)),
                    "{}: {:?}", algo, e);
            assert_eq!(cert.keys().with_policy(p, None).count(), 0,
                       "{}", algo);
            tested += 1;
        }

        // All or nothing: a backend has either all of them or none.
        assert!(tested == 0 || tested == 3);
        Ok(())
    }

    /// The signature algorithms of RFC 9980, Section 2.1, and the
    /// section with the rule on the digest size.
    const SIGNATURE_ALGORITHMS: [(u8, &str); 5] = [
        (30, "5.3.1"),
        (31, "5.3.1"),
        (32, "6.2.1"),
        (33, "6.2.1"),
        (34, "6.2.1"),
    ];

    /// What RFC 9980 says about each signature algorithm and signature
    /// version.
    #[test]
    fn signature_version() {
        let ok = |version: u8, pk_algo: u8| {
            check_signature_version(version, pk_algo.into()).is_ok()
        };

        for pk_algo in 0..=255 {
            for version in 2..=7 {
                let expected = match pk_algo {
                    // RFC 9980, Section 5.3.1: "MUST be used only
                    // with v6 signatures, [...] or newer versions".
                    30 | 31 => version >= 6,
                    // RFC 9980, Section 6.2.1: "MUST be used only
                    // with v6 signatures".
                    32 | 33 | 34 => version == 6,
                    // The rule says nothing about any other
                    // algorithm, including the ML-KEM composites and
                    // those that we do not know.
                    _ => true,
                };
                assert_eq!(ok(version, pk_algo), expected,
                           "v{} {}", version, pk_algo);
            }
        }
    }

    /// The error names what is wrong.
    #[test]
    fn signature_version_error() {
        for (pk_algo, section) in SIGNATURE_ALGORITHMS {
            let e = check_signature_version(4, pk_algo.into()).unwrap_err();
            assert!(matches!(e.downcast_ref::<Error>(),
                             Some(Error::PolicyViolation(_, None))));
            let e = e.to_string();
            assert!(e.starts_with("v4 signature using "), "{}", e);
            assert!(e.contains(&format!("(RFC 9980, Section {})", section)),
                    "{}", e);
        }
    }

    /// What RFC 9980 says about each signature algorithm and hash
    /// algorithm.
    #[test]
    fn digest_size() {
        let ok = |pk_algo: u8, hash_algo: u8| {
            check_digest_size(pk_algo.into(), hash_algo.into()).is_ok()
        };

        // The hash algorithms with a digest size of at least 256
        // bits, RFC 9580, Section 9.5: SHA2-256, SHA2-384, SHA2-512,
        // SHA3-256, and SHA3-512.
        let large = [8, 9, 10, 12, 14];
        // And those with a smaller digest size: MD5, SHA-1,
        // RIPEMD-160, and SHA2-224.
        let small = [1, 2, 3, 11];

        for pk_algo in 0..=255 {
            let rfc9980 =
                SIGNATURE_ALGORITHMS.iter().any(|(a, _)| *a == pk_algo);
            assert_eq!(rfc9980, (30..=34).contains(&pk_algo));

            for hash_algo in 0..=255 {
                if rfc9980 {
                    // RFC 9980, Sections 5.3.1 and 6.2.1: "MUST use a
                    // hash algorithm with a digest size of at least
                    // 256 bits", and a verifying implementation "MUST
                    // reject" any other.  That includes the hash
                    // algorithms that we do not know.
                    assert_eq!(ok(pk_algo, hash_algo),
                               large.contains(&hash_algo),
                               "{} {}", pk_algo, hash_algo);
                    assert!(! (ok(pk_algo, hash_algo)
                               && small.contains(&hash_algo)));
                } else {
                    // The rule says nothing about any other
                    // algorithm, including the ML-KEM composites and
                    // those that we do not know.
                    assert!(ok(pk_algo, hash_algo),
                            "{} {}", pk_algo, hash_algo);
                }
            }
        }
    }

    /// The error names what is wrong.
    #[test]
    fn digest_size_error() {
        for (pk_algo, section) in SIGNATURE_ALGORITHMS {
            let e = check_digest_size(pk_algo.into(), HashAlgorithm::SHA224)
                .unwrap_err();
            assert!(matches!(e.downcast_ref::<Error>(),
                             Some(Error::PolicyViolation(_, None))));
            let e = e.to_string();
            assert!(e.contains(&format!(
                "signature using SHA224 (RFC 9980, Section {})", section)),
                    "{}", e);
        }
    }

    /// We sign with the requested hash algorithm unless it violates
    /// the minimum digest size of RFC 9980 for one of the signing
    /// keys; then we sign with SHA-256, like RNP.
    #[test]
    fn signing_hash() {
        let sha256 = HashAlgorithm::SHA256;
        // The hash algorithms with a digest size of at least 256
        // bits, RFC 9580, Section 9.5, see `digest_size`.
        let large = [8, 9, 10, 12, 14];
        let classic = [PublicKeyAlgorithm::RSAEncryptSign,
                       PublicKeyAlgorithm::EdDSA,
                       PublicKeyAlgorithm::Ed25519,
                       PublicKeyAlgorithm::Ed448];

        for hash_algo in 0..=255 {
            let requested = HashAlgorithm::from(hash_algo);
            let enough = large.contains(&hash_algo);

            // Without signing keys, and with keys of any other
            // algorithm, this is what was requested.
            assert_eq!(signing_hash_algo(requested, []), requested);
            assert_eq!(signing_hash_algo(requested, classic), requested);

            for pk_algo in 0..=255 {
                let pk_algo = PublicKeyAlgorithm::from(pk_algo);
                let rfc9980 = SIGNATURE_ALGORITHMS.iter()
                    .any(|(a, _)| *a == u8::from(pk_algo));
                let expected = if rfc9980 && ! enough {
                    sha256
                } else {
                    requested
                };

                assert_eq!(signing_hash_algo(requested, [pk_algo]),
                           expected, "{} {}", pk_algo, requested);

                // Next to keys of other algorithms, in any order.
                let mut algos = classic.to_vec();
                algos.insert(1, pk_algo);
                assert_eq!(signing_hash_algo(requested, algos.clone()),
                           expected, "{:?} {}", algos, requested);
                algos.reverse();
                assert_eq!(signing_hash_algo(requested, algos.clone()),
                           expected, "{:?} {}", algos, requested);
            }
        }
    }

    /// The policy rejects signatures that violate the signature
    /// version binding or the rule on the digest size, and only
    /// those.
    ///
    /// The signatures are not signatures, see `dummy_signature`.
    /// Whether a signature that the cryptographic backend can verify
    /// is rejected is tested at the interface, see
    /// `rfc9980_digest_size`, `rfc9980_signature_version`, and
    /// `rfc9980_self_signatures`.
    #[test]
    fn policy_checks_signatures() -> Result<()> {
        use crate::testdata::signatures::dummy_signature;

        let p = &OctopusPolicy::default();
        let standard = &StandardPolicy::new();
        let secs = [HashAlgoSecurity::SecondPreImageResistance,
                    HashAlgoSecurity::CollisionResistance];

        // Any fingerprints will do.  A signature that names a v4
        // fingerprint is a v4 signature.
        let issuer = rfc9980::VECTORS[0].cert().fingerprint();
        let v4_issuer = rfc9980::VECTORS[1].cert().fingerprint();
        assert!(matches!(v4_issuer, openpgp::Fingerprint::V4(_)));

        // The signature version binding.
        for (pk_algo, section) in SIGNATURE_ALGORITHMS {
            // The standard policy accepts a v4 signature, we do not.
            let sig =
                dummy_signature(pk_algo, HashAlgorithm::SHA512, &v4_issuer)?;
            assert_eq!(sig.version(), 4);
            assert!(check_signature(&sig).is_err());
            for sec in secs {
                assert!(standard.signature(&sig, sec).is_ok());
                let e = p.signature(&sig, sec).unwrap_err().to_string();
                assert!(e.contains(&format!(
                    "v4 signature using {} (RFC 9980, Section {})",
                    sig.pk_algo(), section)),
                        "{}: {}", pk_algo, e);
            }

            let sig =
                dummy_signature(pk_algo, HashAlgorithm::SHA512, &issuer)?;
            assert_eq!(sig.version(), 6);
            assert!(check_signature(&sig).is_ok());
            for sec in secs {
                assert!(p.signature(&sig, sec).is_ok(), "{}", pk_algo);
            }
        }

        // The minimum digest size.

        for (pk_algo, section) in SIGNATURE_ALGORITHMS {
            // The standard policy accepts SHA2-224, we do not.
            let sig = dummy_signature(pk_algo, HashAlgorithm::SHA224, &issuer)?;
            assert_eq!(sig.version(), 6);
            assert!(check_signature(&sig).is_err());
            for sec in secs {
                assert!(standard.signature(&sig, sec).is_ok());
                let e = p.signature(&sig, sec).unwrap_err().to_string();
                assert!(e.contains(&format!("RFC 9980, Section {}", section)),
                        "{}: {}", pk_algo, e);
            }

            // Hash algorithms that the standard policy rejects, too.
            for hash_algo in [HashAlgorithm::MD5,
                              HashAlgorithm::SHA1,
                              HashAlgorithm::RipeMD]
            {
                let sig = dummy_signature(pk_algo, hash_algo, &issuer)?;
                for sec in secs {
                    assert!(p.signature(&sig, sec).is_err(),
                            "{} {}", pk_algo, hash_algo);
                }
            }

            for hash_algo in [HashAlgorithm::SHA256,
                              HashAlgorithm::SHA384,
                              HashAlgorithm::SHA512,
                              HashAlgorithm::SHA3_256,
                              HashAlgorithm::SHA3_512]
            {
                let sig = dummy_signature(pk_algo, hash_algo, &issuer)?;
                for sec in secs {
                    assert!(standard.signature(&sig, sec).is_ok());
                    assert!(p.signature(&sig, sec).is_ok(),
                            "{} {}", pk_algo, hash_algo);
                }
            }
        }

        // Other algorithms are not affected: Ed25519, and an
        // algorithm that we do not know.
        for pk_algo in [27, 37] {
            for issuer in [&issuer, &v4_issuer] {
                let sig =
                    dummy_signature(pk_algo, HashAlgorithm::SHA224, issuer)?;
                assert!(check_signature(&sig).is_ok());
                for sec in secs {
                    assert!(p.signature(&sig, sec).is_ok(), "{}", pk_algo);
                }
            }
        }

        // The detached signatures of RFC 9980, Appendix A satisfy the
        // rule.
        let mut algos = Vec::new();
        for s in rfc9980::SIGNATURES {
            let sig = s.packet();
            algos.push(u8::from(sig.pk_algo()));
            assert!(check_signature(&sig).is_ok());
            for sec in secs {
                assert!(p.signature(&sig, sec).is_ok(), "{}", s.section);
            }
        }
        assert_eq!(algos,
                   SIGNATURE_ALGORITHMS.iter().map(|(a, _)| *a)
                   .collect::<Vec<_>>());
        Ok(())
    }

    /// The policy and the relaxed policy also reject self-signatures
    /// that violate the rule on the digest size, so a certificate
    /// with a primary key using a signature algorithm of RFC 9980 is
    /// not valid if all of its self-signatures use SHA2-224.
    ///
    /// Making such a certificate requires a cryptographic backend
    /// that supports the algorithm.  With the other backends, this
    /// tests nothing.
    #[test]
    fn policy_checks_self_signatures() -> Result<()> {
        use crate::testdata::signatures::cert_with_self_signature;

        let p = &OctopusPolicy::default();
        let standard = &StandardPolicy::new();

        let mut tested = 0;
        for v in rfc9980::VECTORS {
            let algo = PublicKeyAlgorithm::from(v.primary.algo);
            if ! FAST_SIGNATURE_ALGORITHMS.contains(&algo) {
                continue;
            }
            if ! algo.is_supported() {
                eprintln!("{} is not supported by the cryptographic \
                           backend, not testing a self-signature", algo);
                continue;
            }
            let section = SIGNATURE_ALGORITHMS.iter()
                .find(|(a, _)| *a == v.primary.algo).unwrap().1;

            let cert_with = |hash_algo| -> Result<Cert> {
                let cert = cert_with_self_signature(v.tsk, hash_algo)?;
                let sig = cert.userids().next().unwrap()
                    .self_signatures().next().unwrap();
                assert_eq!(sig.version(), 6);
                assert_eq!(sig.pk_algo(), algo);
                Ok(cert)
            };

            let cert = cert_with(HashAlgorithm::SHA256)?;
            assert!(cert.with_policy(standard, None).is_ok());
            assert!(cert.with_policy(p, None).is_ok(), "{}", v.section);
            assert!(cert.with_policy(RELAXED, None).is_ok(), "{}", v.section);

            let cert = cert_with(HashAlgorithm::SHA224)?;
            assert!(cert.with_policy(standard, None).is_ok());
            let e = cert.with_policy(p, None).unwrap_err();
            assert!(format!("{:?}", e).contains(
                &format!("RFC 9980, Section {}", section)),
                    "{}: {:?}", v.section, e);
            let e = cert.with_policy(RELAXED, None).unwrap_err();
            assert!(format!("{:?}", e).contains(
                &format!("RFC 9980, Section {}", section)),
                    "{}: {:?}", v.section, e);
            assert_eq!(cert.keys().with_policy(p, None).count(), 0,
                       "{}", v.section);
            tested += 1;
        }

        // Make sure that we tested what we mean to test.
        match rfc9980::backend_has_rfc9980() {
            Some(true) => assert_eq!(tested, 3),
            Some(false) => assert_eq!(tested, 0),
            None => assert!(tested == 0 || tested == 3),
        }
        Ok(())
    }

    /// The relaxed policy accepts what the policy rejects, except for
    /// the signatures that violate the rules of RFC 9980.
    #[test]
    fn relaxed_policy() -> Result<()> {
        use openpgp::packet::Tag;
        use openpgp::policy::AsymmetricAlgorithm;
        use crate::testdata::signatures::dummy_signature;

        let secs = [HashAlgoSecurity::SecondPreImageResistance,
                    HashAlgoSecurity::CollisionResistance];
        let issuer = rfc9980::VECTORS[0].cert().fingerprint();
        let v4_issuer = rfc9980::VECTORS[1].cert().fingerprint();

        // A policy that rejects whatever we ask it about.
        let mut p = OctopusPolicy::default();
        p.standard_mut().reject_all_hashes();
        p.standard_mut().reject_asymmetric_algo(AsymmetricAlgorithm::EdDSA);
        p.standard_mut().reject_symmetric_algo(SymmetricAlgorithm::AES256);
        p.standard_mut().reject_aead_algo(AEADAlgorithm::OCB);
        p.standard_mut().reject_packet_tag(Tag::Literal);

        // The signatures.
        for (pk_algo, section) in SIGNATURE_ALGORITHMS {
            for (hash_algo, issuer, good) in [
                (HashAlgorithm::SHA256, &issuer, true),
                (HashAlgorithm::SHA512, &issuer, true),
                (HashAlgorithm::SHA224, &issuer, false),
                (HashAlgorithm::SHA1, &issuer, false),
                (HashAlgorithm::SHA512, &v4_issuer, false),
            ] {
                let sig = dummy_signature(pk_algo, hash_algo, issuer)?;
                for sec in secs {
                    assert!(p.signature(&sig, sec).is_err());
                    let r = RELAXED.signature(&sig, sec);
                    assert_eq!(r.is_ok(), good,
                               "{} {} v{}", pk_algo, hash_algo, sig.version());
                    if let Err(e) = r {
                        assert!(e.to_string().contains(
                            &format!("(RFC 9980, Section {})", section)),
                                "{}", e);
                    }
                }
            }
        }

        // Signatures using other algorithms are all accepted.
        for pk_algo in [27, 37] {
            for hash_algo in [HashAlgorithm::MD5,
                              HashAlgorithm::SHA1,
                              HashAlgorithm::SHA224,
                              HashAlgorithm::SHA512]
            {
                for issuer in [&issuer, &v4_issuer] {
                    let sig = dummy_signature(pk_algo, hash_algo, issuer)?;
                    for sec in secs {
                        assert!(p.signature(&sig, sec).is_err());
                        assert!(RELAXED.signature(&sig, sec).is_ok(),
                                "{} {}", pk_algo, hash_algo);
                    }
                }
            }
        }

        // Everything else is accepted.  This includes the keys that
        // violate the key version binding: the certificate can be
        // looked at, and we report the key as unusable.
        for algo in ALGORITHMS {
            let (cert, _) = cert_with_subkey(4, algo)?;
            assert_eq!(cert.with_policy(RELAXED, None)?.keys().count(), 2);
            for ka in cert.with_policy(NP, None)?.keys() {
                // The policy rejects the primary key because of its
                // algorithm, and the subkey because of the key
                // version binding.
                assert_eq!(p.key(&ka).is_err(),
                           ka.primary()
                           || algo != PublicKeyAlgorithm::MLKEM768_X25519,
                           "{}", algo);
                assert!(RELAXED.key(&ka).is_ok());
            }
        }
        assert!(p.symmetric_algorithm(SymmetricAlgorithm::AES256).is_err());
        assert!(RELAXED.symmetric_algorithm(SymmetricAlgorithm::AES256)
                .is_ok());
        assert!(p.aead_algorithm(AEADAlgorithm::OCB).is_err());
        assert!(RELAXED.aead_algorithm(AEADAlgorithm::OCB).is_ok());
        let literal = Packet::Literal(
            openpgp::packet::Literal::new(openpgp::types::DataFormat::Binary));
        assert!(p.packet(&literal).is_err());
        assert!(RELAXED.packet(&literal).is_ok());
        Ok(())
    }

    /// Everything else is decided by the standard policy.
    #[test]
    fn policy_applies_standard_policy() -> Result<()> {
        use openpgp::packet::Tag;
        use openpgp::policy::AsymmetricAlgorithm;
        use openpgp::types::SignatureType;

        let (cert, _) = CertBuilder::general_purpose(Some("alice"))
            .set_cipher_suite(CipherSuite::P256)
            .generate()?;
        let np = cert.with_policy(NP, None)?;
        let sig = np.primary_userid()?.binding_signature().clone();
        assert_eq!(sig.typ(), SignatureType::PositiveCertification);
        let literal = Packet::Literal(
            openpgp::packet::Literal::new(openpgp::types::DataFormat::Binary));

        // By default, all of these are fine.
        let p = OctopusPolicy::default();
        assert_eq!(cert.with_policy(&p, None)?.keys().count(), 3);
        for ka in np.keys() {
            assert!(p.key(&ka).is_ok());
        }
        assert!(p.signature(
            &sig, HashAlgoSecurity::SecondPreImageResistance).is_ok());
        assert!(p.symmetric_algorithm(SymmetricAlgorithm::AES256).is_ok());
        assert!(p.aead_algorithm(AEADAlgorithm::OCB).is_ok());
        assert!(p.packet(&literal).is_ok());

        // The key.
        let mut p = OctopusPolicy::default();
        p.standard_mut().reject_asymmetric_algo(AsymmetricAlgorithm::NistP256);
        assert!(cert.with_policy(&p, None).is_err());
        for ka in np.keys() {
            assert!(p.key(&ka).is_err());
        }
        assert!(p.standard().asymmetric_algo_cutoff(
            AsymmetricAlgorithm::NistP256).is_some());

        // The signature.
        let mut p = OctopusPolicy::default();
        assert_eq!(sig.hash_algo(), HashAlgorithm::SHA512);
        p.standard_mut().reject_hash(HashAlgorithm::SHA512);
        assert!(p.signature(
            &sig, HashAlgoSecurity::SecondPreImageResistance).is_err());
        assert!(cert.with_policy(&p, None).is_err());

        // The symmetric algorithm.
        let mut p = OctopusPolicy::default();
        p.standard_mut().reject_symmetric_algo(SymmetricAlgorithm::AES256);
        assert!(p.symmetric_algorithm(SymmetricAlgorithm::AES256).is_err());
        assert!(p.symmetric_algorithm(SymmetricAlgorithm::AES128).is_ok());

        // The AEAD algorithm.
        let mut p = OctopusPolicy::default();
        p.standard_mut().reject_aead_algo(AEADAlgorithm::OCB);
        assert!(p.aead_algorithm(AEADAlgorithm::OCB).is_err());
        assert!(p.aead_algorithm(AEADAlgorithm::EAX).is_ok());

        // The packet.
        let mut p = OctopusPolicy::default();
        p.standard_mut().reject_packet_tag(Tag::Literal);
        assert!(p.packet(&literal).is_err());

        // And a policy can be made from a standard policy.
        let mut standard = StandardPolicy::new();
        standard.reject_symmetric_algo(SymmetricAlgorithm::AES256);
        let p = OctopusPolicy::from(standard);
        assert!(p.symmetric_algorithm(SymmetricAlgorithm::AES256).is_err());
        Ok(())
    }

    /// The policy asks the standard policy about the S2K with which
    /// secret key material is protected (CVE-2026-115837 of
    /// sequoia-openpgp), with the standard policy's limits on Argon2,
    /// and with those that the context configured.
    #[test]
    fn policy_limits_s2k() -> Result<()> {
        use openpgp::packet::key::SecretKeyMaterial;
        use openpgp::parse::Parse;
        use openpgp::policy::Argon2Limit;

        let argon2 = |t, p, m| S2K::Argon2 { salt: [0; 16], t, p, m };
        let contexts = [S2KContext::Key, S2KContext::SKESK];

        // What the standard policy says, for parameters on both sides
        // of its limits.
        let p = OctopusPolicy::default();
        let standard = StandardPolicy::new();
        for t in [1, 3, 32, 33, 64, 65, 128, 129, 255] {
            for parallelism in [1, 4, 255] {
                for m in 3..=24 {
                    for context in contexts {
                        let s2k = argon2(t, parallelism, m);
                        assert_eq!(p.s2k(&s2k, context).is_ok(),
                                   standard.s2k(&s2k, context).is_ok(),
                                   "{:?} {:?}", s2k, context);
                    }
                }
            }
        }

        // Accepted: the S2K of RFC 9580, Appendix A.5 (t = 1, p = 4,
        // m = 21, the first recommended option of RFC 9106), which
        // is also what the RNP that Thunderbird vendors uses to
        // protect a v6 key on 64-bit systems; and on 32-bit systems
        // (t = 3, p = 4, m = 16), which is also Sequoia's default
        // for Argon2.  A.5 needs sequoia-openpgp 2.5.1: 2.5.0
        // accepts at most m = 20.
        let a5 = openpgp::Cert::from_bytes(
            include_bytes!("../tests/data/rfc9580/A.5.asc"))?;
        let mut a5_s2ks = Vec::new();
        for ka in a5.keys() {
            match ka.key().clone().parts_into_secret()?.secret() {
                SecretKeyMaterial::Encrypted(e) => {
                    assert!(matches!(e.s2k(),
                                     S2K::Argon2 { t: 1, p: 4, m: 21, .. }));
                    a5_s2ks.push(e.s2k().clone());
                },
                _ => panic!("A.5 is locked"),
            }
        }
        assert_eq!(a5_s2ks.len(), 2);
        // What the Octopus protects v6 keys with (answer 11b), and
        // the other kinds of S2K, which have no limits.
        let iterated = S2K::default();
        assert!(matches!(iterated, S2K::Iterated { .. }));
        #[allow(deprecated)]
        let others = [
            iterated,
            S2K::Salted { hash: HashAlgorithm::SHA256, salt: [0; 8] },
            S2K::Simple { hash: HashAlgorithm::SHA256 },
        ];
        for s2k in a5_s2ks.iter().chain(others.iter())
            .chain([argon2(3, 4, 16), S2K::argon2_defaults()?].iter())
        {
            for context in contexts {
                assert!(p.s2k(s2k, context).is_ok(), "{:?}", s2k);
            }
        }

        // Refused: more memory, or more passes, than the limits.
        for s2k in [argon2(1, 4, 22), argon2(33, 4, 21), argon2(65, 4, 20),
                    argon2(129, 4, 19), argon2(255, 255, 255)]
        {
            for context in contexts {
                assert!(p.s2k(&s2k, context).is_err(), "{:?}", s2k);
            }
        }

        // The limits that the context configured apply.
        let mut p = OctopusPolicy::default();
        p.standard_mut().clear_argon2_limits();
        p.standard_mut().limit_argon2(Argon2Limit::new(None, None, None, 9));
        assert!(p.s2k(&argon2(1, 1, 9), S2KContext::Key).is_ok());
        assert!(p.s2k(&argon2(1, 1, 10), S2KContext::Key).is_err());
        assert!(p.s2k(&argon2(1, 1, 10), S2KContext::SKESK).is_err());
        Ok(())
    }
}
