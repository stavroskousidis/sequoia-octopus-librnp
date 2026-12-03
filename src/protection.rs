//! Protection of secret key material with a password.

use sequoia_openpgp as openpgp;
use openpgp::{
    crypto::{
        Password,
        S2K,
    },
    packet::{
        Key,
        key::{
            KeyParts,
            KeyRole,
            SecretParts,
            UnspecifiedRole,
        },
    },
    types::{
        AEADAlgorithm,
        SymmetricAlgorithm,
    },
};

/// The symmetric algorithm used to protect version 6 secret keys.
const V6_SYMMETRIC_ALGORITHM: SymmetricAlgorithm = SymmetricAlgorithm::AES256;

/// The AEAD algorithm used to protect version 6 secret keys.
const V6_AEAD_ALGORITHM: AEADAlgorithm = AEADAlgorithm::OCB;

/// Protects the secret key material of `key` with `password`.
///
/// Version 6 keys are protected using AEAD (S2K usage octet 253)
/// with AES-256 and OCB, and the iterated and salted S2K (RFC 9580,
/// Sections 3.7.1.3 and 5.5.3).  Older keys are protected as Sequoia
/// protects them by default.
///
/// AEAD binds the protection to the packet type, so the key's
/// run-time role must be the primary or the subordinate role.
/// Returns an error if the secret key material is already protected.
pub fn encrypt_secret<R>(key: Key<SecretParts, R>, password: &Password)
                         -> openpgp::Result<Key<SecretParts, R>>
where
    R: KeyRole,
{
    if key.version() != 6 {
        return key.encrypt_secret(password);
    }

    let (key, mut secret) = key.take_secret();
    secret.encrypt_in_place_with(&key, S2K::default(),
                                 V6_SYMMETRIC_ALGORITHM,
                                 Some(V6_AEAD_ALGORITHM),
                                 password)?;
    Ok(key.add_secret(secret).0)
}

/// Sets the run-time role of `key`, keeping its type.
///
/// Sequoia decrypts and encrypts secret key material that is
/// protected using AEAD (S2K usage octet 253) only if it knows
/// whether the key is a primary key or a subkey, because the packet
/// type is part of the associated data (RFC 9580, Section 5.5.3).
/// `role_into_unspecified` forgets that.
pub fn with_role<P>(key: Key<P, UnspecifiedRole>, primary: bool)
                    -> Key<P, UnspecifiedRole>
where
    P: KeyParts,
{
    if primary {
        key.role_into_primary().role_as_unspecified().clone()
    } else {
        key.role_into_subordinate().role_as_unspecified().clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use openpgp::{
        cert::{
            CertBuilder,
            CipherSuite,
            amalgamation::key::PrimaryKey,
        },
        Profile,
        packet::key::SecretKeyMaterial,
    };

    use crate::testdata::protection::{
        assert_protected_as_before,
        assert_v6_protection,
    };

    /// A certificate whose keys use classic algorithms, so that every
    /// backend has them, with a primary key, a signing subkey and an
    /// encryption subkey.
    fn cert(profile: Profile) -> openpgp::Cert {
        CertBuilder::new()
            .set_profile(profile).unwrap()
            .set_cipher_suite(CipherSuite::Cv25519)
            .add_userid("Alice <alice@example.org>")
            .add_signing_subkey()
            .add_transport_encryption_subkey()
            .generate().unwrap().0
    }

    /// Version 6 keys are protected using AEAD with AES-256 and OCB,
    /// and the iterated and salted S2K (answer 11b).
    #[test]
    fn encrypt_secret_v6() {
        let password: Password = "streng geheim".into();
        let cert = cert(Profile::RFC9580);
        assert_eq!(cert.keys().secret().count(), 3);
        for ka in cert.keys().secret() {
            let key = ka.key().clone();
            assert_eq!(key.version(), 6);
            let protected = encrypt_secret(key.clone(), &password).unwrap();
            assert_v6_protection(&protected);

            // Only the password decrypts it, and we get back what we
            // had.
            assert!(protected.clone().decrypt_secret(&"falsch".into())
                    .is_err());
            let decrypted = protected.decrypt_secret(&password).unwrap();
            assert_eq!(decrypted.secret(), key.secret());
        }

        // Without a role, the key cannot be protected (F155 of the
        // project's status).
        let key = cert.primary_key().key().clone().parts_into_secret()
            .unwrap().role_into_unspecified();
        assert!(encrypt_secret(key, &password).is_err());
    }

    /// `with_role` restores the role, and the role matters: key
    /// material protected using AEAD as a subkey does not decrypt as
    /// a primary key, and vice versa, because the packet type is
    /// authenticated (RFC 9580, Section 5.5.3).
    #[test]
    fn with_role_v6() {
        // A cheap S2K: this is not about the S2K.
        let s2k = S2K::new_iterated(
            openpgp::types::HashAlgorithm::SHA256, 1024).unwrap();
        let protect = |key: Key<SecretParts, UnspecifiedRole>| {
            let (key, mut secret) = key.take_secret();
            secret.encrypt_in_place_with(&key, s2k.clone(),
                                         V6_SYMMETRIC_ALGORITHM,
                                         Some(V6_AEAD_ALGORITHM),
                                         &"password".into())
                .map(|()| key.add_secret(secret).0)
        };

        let cert = cert(Profile::RFC9580);
        for ka in cert.keys().secret() {
            let key = ka.key().clone();
            let unspecified = key.clone().role_into_unspecified();
            assert!(protect(unspecified.clone()).is_err());

            for primary in [true, false] {
                let protected =
                    protect(with_role(unspecified.clone(), primary)).unwrap();
                for as_primary in [true, false] {
                    let r = with_role(protected.clone().role_into_unspecified(),
                                      as_primary)
                        .decrypt_secret(&"password".into());
                    if primary == as_primary {
                        assert_eq!(r.unwrap().secret(), key.secret());
                    } else {
                        assert!(r.is_err());
                    }
                }
            }
        }
    }

    /// Version 4 keys are protected as before.
    #[test]
    fn encrypt_secret_v4() {
        let password: Password = "streng geheim".into();
        let cert = cert(Profile::RFC4880);
        assert_eq!(cert.keys().secret().count(), 3);
        for ka in cert.keys().secret() {
            let key = ka.key().clone();
            assert_eq!(key.version(), 4);
            let protected = encrypt_secret(key.clone(), &password).unwrap();
            assert_protected_as_before(&protected);
            let decrypted = protected.decrypt_secret(&password).unwrap();
            assert_eq!(decrypted.secret(), key.secret());

        }

        // A v4 key does not need its role.
        let key = cert.primary_key().key().clone().parts_into_secret()
            .unwrap().role_into_unspecified();
        assert_protected_as_before(&encrypt_secret(key, &password).unwrap());
    }

    /// Protecting protected key material is an error.
    #[test]
    fn encrypt_secret_twice() {
        let password: Password = "streng geheim".into();
        for profile in [Profile::RFC9580, Profile::RFC4880] {
            let cert = cert(profile);
            let key = cert.primary_key().key().clone().parts_into_secret()
                .unwrap();
            let protected = encrypt_secret(key, &password).unwrap();
            assert!(matches!(protected.secret(),
                             SecretKeyMaterial::Encrypted(_)));
            assert!(encrypt_secret(protected, &password).is_err());
        }
    }
}
