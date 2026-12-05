use sequoia_openpgp as openpgp;
use openpgp::{
    armor,
    KeyID,
    Fingerprint,
    KeyHandle,
    packet::{
        UserID,
    },
    policy::AsymmetricAlgorithm,
    types::{
        AEADAlgorithm,
        Curve,
        HashAlgorithm,
        SymmetricAlgorithm,
        PublicKeyAlgorithm,
        ReasonForRevocation,
        KeyFlags,
        SignatureType,
    }
};

use crate::{
    Keygrip,
    error::*,
};

pub trait ToRnpId {
    fn to_rnp_id(&self) -> &str;
}

pub trait FromRnpId {
    fn from_rnp_id(id: &str) -> Result<Self>
        where Self: Sized;
}

impl ToRnpId for SymmetricAlgorithm {
    fn to_rnp_id(&self) -> &str {
        use SymmetricAlgorithm::*;
        #[allow(deprecated)]
        match self {
            Unencrypted => "PLAINTEXT",
            IDEA => "IDEA",
            TripleDES => "TRIPLEDES",
            CAST5 => "CAST5",
            Blowfish => "BLOWFISH",
            AES128 => "AES128",
            AES192 => "AES192",
            AES256 => "AES256",
            Twofish => "TWOFISH",
            Camellia128 => "CAMELLIA128",
            Camellia192 => "CAMELLIA192",
            Camellia256 => "CAMELLIA256",
            _ => "unknown",
        }
    }
}

impl FromRnpId for SymmetricAlgorithm {
    fn from_rnp_id(id: &str) -> Result<Self> {
        use SymmetricAlgorithm::*;
        #[allow(deprecated)]
        match id.to_uppercase().as_str() {
            "IDEA" => Ok(IDEA),
            "TRIPLEDES" => Ok(TripleDES),
            "CAST5" => Ok(CAST5),
            "BLOWFISH" => Ok(Blowfish),
            "AES128" => Ok(AES128),
            "AES192" => Ok(AES192),
            "AES256" => Ok(AES256),
            "TWOFISH" => Ok(Twofish),
            "CAMELLIA128" => Ok(Camellia128),
            "CAMELLIA192" => Ok(Camellia192),
            "CAMELLIA256" => Ok(Camellia256),
            "SM4" => Err(RNP_ERROR_NOT_SUPPORTED),
            _ => {
                global_warn!("unknown symmetric algorithm: {:?}", id);
                Err(RNP_ERROR_BAD_PARAMETERS)
            },
        }
    }
}

impl FromRnpId for Option<AEADAlgorithm> {
    fn from_rnp_id(id: &str) -> Result<Self> {
        use AEADAlgorithm::*;
        match id.to_uppercase().as_str() {
            "NONE" => Ok(None),
            "EAX" => Ok(Some(EAX)),
            "OCB" => Ok(Some(OCB)),
            _ => {
                global_warn!("unknown AEAD algorithm: {:?}", id);
                Err(RNP_ERROR_BAD_PARAMETERS)
            },
        }
    }
}

impl ToRnpId for PublicKeyAlgorithm {
    fn to_rnp_id(&self) -> &str {
        use PublicKeyAlgorithm::*;
        #[allow(deprecated)]
        match self {
            RSAEncryptSign => "RSA",
            RSAEncrypt => "RSA",
            RSASign => "RSA",
            ElGamalEncrypt => "ELGAMAL",
            DSA => "DSA",
            ECDH => "ECDH",
            ECDSA => "ECDSA",
            ElGamalEncryptSign => "ELGAMAL",
            EdDSA => "EDDSA",
            X25519 => "X25519",
            X448 => "X448",
            Ed25519 => "ED25519",
            Ed448 => "ED448",
            MLDSA65_Ed25519 => "ML-DSA-65+ED25519",
            MLDSA87_Ed448 => "ML-DSA-87+ED448",
            SLHDSA128s => "SLH-DSA-SHAKE-128s",
            SLHDSA128f => "SLH-DSA-SHAKE-128f",
            SLHDSA256s => "SLH-DSA-SHAKE-256s",
            MLKEM768_X25519 => "ML-KEM-768+X25519",
            MLKEM1024_X448 => "ML-KEM-1024+X448",
            _ => "unknown",
        }
    }
}

impl FromRnpId for PublicKeyAlgorithm {
    fn from_rnp_id(id: &str) -> Result<Self> {
        use PublicKeyAlgorithm::*;
        #[allow(deprecated)]
        match id.to_uppercase().as_str() {
            "RSA" =>     Ok(RSAEncryptSign),
            "DSA" =>     Ok(DSA),
            "ELGAMAL" => Ok(ElGamalEncrypt),
            "ECDSA" =>   Ok(ECDSA),
            "ECDH" =>    Ok(ECDH),
            "EDDSA" =>   Ok(EdDSA),
            "SM2" =>     Err(RNP_ERROR_NOT_SUPPORTED),
            // RFC 9980, Section 2.1, with RNP's names.
            "ML-DSA-65+ED25519" => Ok(MLDSA65_Ed25519),
            "ML-DSA-87+ED448" => Ok(MLDSA87_Ed448),
            "SLH-DSA-SHAKE-128S" => Ok(SLHDSA128s),
            "SLH-DSA-SHAKE-128F" => Ok(SLHDSA128f),
            "SLH-DSA-SHAKE-256S" => Ok(SLHDSA256s),
            "ML-KEM-768+X25519" => Ok(MLKEM768_X25519),
            "ML-KEM-1024+X448" => Ok(MLKEM1024_X448),
            _ => {
                global_warn!("unknown public key algorithm: {:?}", id);
                Err(RNP_ERROR_BAD_PARAMETERS)
            },
        }
    }
}

impl ToRnpId for Curve {
    fn to_rnp_id(&self) -> &str {
        use Curve::*;
        match self {
            NistP256 => "NIST P-256",
            NistP384 => "NIST P-384",
            NistP521 => "NIST P-521",
            BrainpoolP256 => "brainpoolP256r1",
            BrainpoolP512 => "brainpoolP512r1",
            Ed25519 => "Ed25519",
            Cv25519 => "Curve25519",
            _ => "unknown",
        }
    }
}

impl FromRnpId for Curve {
    fn from_rnp_id(id: &str) -> Result<Self> {
        use Curve::*;
        match id.to_uppercase().as_str() {
            "NIST P-256" => Ok(NistP256),
            "NIST P-384" => Ok(NistP384),
            "NIST P-521" => Ok(NistP521),
            "BRAINPOOLP256R1" => Ok(BrainpoolP256),
            "BRAINPOOLP512R1" => Ok(BrainpoolP512),
            "ED25519" => Ok(Ed25519),
            "CURVE25519" => Ok(Cv25519),
            "SECP256K1" => Err(RNP_ERROR_NOT_SUPPORTED),
            "SM2" => Err(RNP_ERROR_NOT_SUPPORTED),
            _ => {
                global_warn!("unknown curve: {:?}", id);
                Err(RNP_ERROR_BAD_PARAMETERS)
            },
        }
    }
}

impl ToRnpId for HashAlgorithm {
    fn to_rnp_id(&self) -> &str {
        use HashAlgorithm::*;
        match self {
            MD5 => "MD5",
            SHA1 => "SHA1",
            RipeMD => "RIPEMD160",
            SHA256 => "SHA256",
            SHA384 => "SHA384",
            SHA512 => "SHA512",
            SHA224 => "SHA224",
            _ => "unknown",
        }
    }
}

impl FromRnpId for HashAlgorithm {
    fn from_rnp_id(id: &str) -> Result<Self> {
        use HashAlgorithm::*;
        match id.to_uppercase().as_str() {
            "MD5" => Ok(MD5),
            "SHA1" => Ok(SHA1),
            "RIPEMD160" => Ok(RipeMD),
            "SHA256" => Ok(SHA256),
            "SHA384" => Ok(SHA384),
            "SHA512" => Ok(SHA512),
            "SHA224" => Ok(SHA224),
            "SM3" => Err(RNP_ERROR_NOT_SUPPORTED),
            _ => {
                global_warn!("unknown hash algorithm: {:?}", id);
                Err(RNP_ERROR_BAD_PARAMETERS)
            },
        }
    }
}

/// Extensions for AsymmetricAlgorihm.
pub trait AsymmetricAlgorithmExt {
    /// Returns all AsymmetricAlgorithms matching the given RNP name.
    ///
    /// AsymmetricAlgorithm is more fine-grained as it includes the
    /// key length.  To compensate, we return all RSA values here,
    /// with the most appropriate representative as the first value.
    fn all_from_rnp_id(id: &str) -> Result<Vec<AsymmetricAlgorithm>> {
        use AsymmetricAlgorithm::*;
        match id.to_uppercase().as_str() {
            "RSA" => Ok(vec![RSA2048, RSA1024, RSA3072, RSA4096]),
            "ELGAMAL" =>
                Ok(vec![ElGamal2048, ElGamal1024, ElGamal3072, ElGamal4096]),
            "DSA" => Ok(vec![DSA2048, DSA1024, DSA3072, DSA4096]),
            "SM2" => Ok(vec![]),
            // XXX: Add more algorithms as more RNP_ALGNAME_* symbols
            // are added.
            _ => {
                global_warn!("unknown symmetric algorithm: {:?}", id);
                Err(RNP_ERROR_BAD_PARAMETERS)
            },
        }
    }
}

impl AsymmetricAlgorithmExt for AsymmetricAlgorithm {}

impl FromRnpId for AsymmetricAlgorithm {
    fn from_rnp_id(id: &str) -> Result<Self> {
        Self::all_from_rnp_id(id)?.get(0).cloned()
            .ok_or(RNP_ERROR_NOT_SUPPORTED)
    }
}

impl ToRnpId for armor::Kind {
    fn to_rnp_id(&self) -> &str {
        use armor::Kind::*;
        match self {
            Message => "message",
            PublicKey => "public key",
            SecretKey => "secret key",
            Signature => "signature",
            _ => "unknown",
        }
    }
}

impl FromRnpId for armor::Kind {
    fn from_rnp_id(id: &str) -> Result<Self> {
        use armor::Kind::*;
        match id.to_uppercase().as_str() {
            "MESSAGE" => Ok(Message),
            "PUBLIC KEY" => Ok(PublicKey),
            "SECRET KEY" => Ok(SecretKey),
            "SIGNATURE" => Ok(Signature),
            _ => {
                global_warn!("unknown symmetric algorithm: {:?}", id);
                Err(RNP_ERROR_BAD_PARAMETERS)
            },
        }
    }
}

impl ToRnpId for ReasonForRevocation {
    fn to_rnp_id(&self) -> &str {
        use ReasonForRevocation::*;
        match self {
            Unspecified => "no",
            KeySuperseded => "superseded",
            KeyCompromised => "compromised",
            KeyRetired => "retired",
            UIDRetired => "no longer valid",
            // Like RNP, map all other codes to the empty string.
            _ => "",
        }
    }
}

impl ToRnpId for SignatureType {
    fn to_rnp_id(&self) -> &str {
        use SignatureType::*;
        match self {
            Binary => "binary",
            Text => "text",
            Standalone => "standalone",
            GenericCertification => "certification (generic)",
            PersonaCertification => "certification (persona)",
            CasualCertification => "certification (casual)",
            PositiveCertification => "certification (positive)",
            SubkeyBinding => "subkey binding",
            PrimaryKeyBinding => "primary key binding",
            DirectKey => "direct",
            KeyRevocation => "key revocation",
            SubkeyRevocation => "subkey revocation",
            CertificationRevocation => "certification revocation",
            Timestamp => "timestamp",
            Confirmation => "third-party",
            // RNP's documentation promises "unknown: " followed by
            // the number, but RNP returns "unknown" for all other
            // types, including certification approvals.  Do the
            // same.
            _ => "unknown",
        }
    }
}

impl FromRnpId for ReasonForRevocation {
    fn from_rnp_id(id: &str) -> Result<Self> {
        use ReasonForRevocation::*;
        match id.to_uppercase().as_str() {
            "NO" => Ok(Unspecified),
            "SUPERSEDED" => Ok(KeySuperseded),
            "COMPROMISED" => Ok(KeyCompromised),
            "RETIRED" => Ok(KeyRetired),
            _ => {
                global_warn!("unknown reason for revocation: {:?}", id);
                Err(RNP_ERROR_BAD_PARAMETERS)
            },
        }
    }
}

#[derive(Debug)]
pub enum RnpIdentifierType {
    UserID,
    KeyID,
    Fingerprint,
    Keygrip,
}

impl FromRnpId for RnpIdentifierType {
    fn from_rnp_id(id: &str) -> Result<Self> {
        match id {
            "userid" =>      Ok(RnpIdentifierType::UserID),
            "keyid" =>       Ok(RnpIdentifierType::KeyID),
            "fingerprint" => Ok(RnpIdentifierType::Fingerprint),
            "grip" =>        Ok(RnpIdentifierType::Keygrip),
            _ => {
                global_warn!("unknown iterator typ: {:?}", id);
                Err(RNP_ERROR_BAD_PARAMETERS)
            },
        }
    }
}

impl RnpIdentifierType {
    pub fn with_identifier(&self, id: &str) -> Result<RnpIdentifier> {
        Ok(match self {
            RnpIdentifierType::UserID =>
                RnpIdentifier::UserID(id.into()),
            RnpIdentifierType::KeyID =>
                RnpIdentifier::KeyID(
                    global_rnp_try_or!(id.parse(), Err(RNP_ERROR_BAD_PARAMETERS))),
            RnpIdentifierType::Fingerprint =>
                RnpIdentifier::Fingerprint(
                    global_rnp_try_or!(id.parse(), Err(RNP_ERROR_BAD_PARAMETERS))),
            RnpIdentifierType::Keygrip =>
                RnpIdentifier::Keygrip(
                    global_rnp_try_or!(id.parse(), Err(RNP_ERROR_BAD_PARAMETERS))),
        })
    }
}

#[derive(Debug)]
pub enum RnpIdentifier {
    UserID(UserID),
    KeyID(KeyID),
    Fingerprint(Fingerprint),
    Keygrip(Keygrip),
}

impl From<KeyHandle> for RnpIdentifier {
    fn from(h: KeyHandle) -> Self {
        match h {
            KeyHandle::KeyID(i) => RnpIdentifier::KeyID(i),
            KeyHandle::Fingerprint(i) => RnpIdentifier::Fingerprint(i),
        }
    }
}

impl From<&KeyHandle> for RnpIdentifier {
    fn from(h: &KeyHandle) -> Self {
        match h {
            KeyHandle::KeyID(i) => RnpIdentifier::KeyID(i.clone()),
            KeyHandle::Fingerprint(i) => RnpIdentifier::Fingerprint(i.clone()),
        }
    }
}

#[derive(Debug)]
pub enum RnpKeyUsage {
    Sign,
    Certify,
    Encrypt,
    Authenticate,
}

impl FromRnpId for RnpKeyUsage {
    fn from_rnp_id(id: &str) -> Result<Self> {
        match id {
            "sign" =>         Ok(RnpKeyUsage::Sign),
            "certify" =>      Ok(RnpKeyUsage::Certify),
            "encrypt" =>      Ok(RnpKeyUsage::Encrypt),
            "authenticate" => Ok(RnpKeyUsage::Authenticate),
            _ => {
                global_warn!("unknown usage: {:?}", id);
                Err(RNP_ERROR_BAD_PARAMETERS)
            },
        }
    }
}

impl RnpKeyUsage {
    pub fn to_keyflags(&self) -> KeyFlags {
        use RnpKeyUsage::*;
        match self {
            Sign => KeyFlags::empty().set_signing(),
            Certify => KeyFlags::empty().set_certification(),
            Encrypt => KeyFlags::empty().set_transport_encryption()
                .set_storage_encryption(),
            Authenticate => KeyFlags::empty().set_authentication(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The names of the public key algorithms in RNP's interface.
    #[test]
    fn public_key_algorithm_names() {
        for (id, name) in [
            // RFC 9580, Section 9.1.
            (1, "RSA"),
            (2, "RSA"),
            (3, "RSA"),
            (16, "ELGAMAL"),
            (17, "DSA"),
            (18, "ECDH"),
            (19, "ECDSA"),
            (20, "ELGAMAL"),
            (22, "EDDSA"),
            (25, "X25519"),
            (26, "X448"),
            (27, "ED25519"),
            (28, "ED448"),
            // RFC 9980, Section 2.1.  RNP's names differ from the
            // RFC's only in the capitalization of "ED".
            (30, "ML-DSA-65+ED25519"),
            (31, "ML-DSA-87+ED448"),
            (32, "SLH-DSA-SHAKE-128s"),
            (33, "SLH-DSA-SHAKE-128f"),
            (34, "SLH-DSA-SHAKE-256s"),
            (35, "ML-KEM-768+X25519"),
            (36, "ML-KEM-1024+X448"),
            // Not assigned by RFC 9580 or RFC 9980.
            (0, "unknown"),
            (21, "unknown"),
            (23, "unknown"),
            (24, "unknown"),
            (29, "unknown"),
            (37, "unknown"),
            (44, "unknown"),
            (100, "unknown"),
            (110, "unknown"),
            (255, "unknown"),
        ] {
            assert_eq!(PublicKeyAlgorithm::from(id).to_rnp_id(), name,
                       "algorithm {}", id);
        }
    }

    /// The names that `rnp_op_generate_create` and
    /// `rnp_op_generate_subkey_create` accept, ignoring the case like
    /// RNP.
    #[test]
    #[allow(deprecated)]
    fn public_key_algorithm_from_names() {
        use PublicKeyAlgorithm::*;

        for (name, algo) in [
            ("RSA", RSAEncryptSign),
            ("DSA", DSA),
            ("ELGAMAL", ElGamalEncrypt),
            ("ECDSA", ECDSA),
            ("ECDH", ECDH),
            ("EDDSA", EdDSA),
            ("ML-DSA-65+ED25519", MLDSA65_Ed25519),
            ("ML-DSA-87+ED448", MLDSA87_Ed448),
            ("SLH-DSA-SHAKE-128s", SLHDSA128s),
            ("SLH-DSA-SHAKE-128f", SLHDSA128f),
            ("SLH-DSA-SHAKE-256s", SLHDSA256s),
            ("ML-KEM-768+X25519", MLKEM768_X25519),
            ("ML-KEM-1024+X448", MLKEM1024_X448),
            // RFC 9980's spelling.
            ("ML-DSA-65+Ed25519", MLDSA65_Ed25519),
            ("ML-DSA-87+Ed448", MLDSA87_Ed448),
            ("eddsa", EdDSA),
        ] {
            assert_eq!(PublicKeyAlgorithm::from_rnp_id(name).ok(),
                       Some(algo), "{}", name);
            // The name we report is one we accept.
            assert_eq!(PublicKeyAlgorithm::from_rnp_id(algo.to_rnp_id())
                       .ok(), Some(algo), "{}", algo);
        }

        // Unchanged: the algorithms of RFC 9580 that RNP's
        // interface names, and those of the draft that RFC 9980 does
        // not have.
        for name in ["X25519", "X448", "ED25519", "ED448",
                     "ML-KEM-768+ECDH-P384", "ML-DSA-65+ECDSA-P384",
                     "ML-DSA-65", "ML-KEM-768", "SLH-DSA-SHAKE", "unknown"]
        {
            assert_eq!(PublicKeyAlgorithm::from_rnp_id(name).err(),
                       Some(RNP_ERROR_BAD_PARAMETERS), "{}", name);
        }
        assert_eq!(PublicKeyAlgorithm::from_rnp_id("SM2").err(),
                   Some(RNP_ERROR_NOT_SUPPORTED));
    }
}
