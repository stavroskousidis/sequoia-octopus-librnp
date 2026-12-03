use std::{
    path::PathBuf,
    ffi::CStr,
};

use libc::{
    c_char,
};

use sequoia_openpgp as openpgp;
use openpgp::{
    Cert,
    Packet,
    packet::Tag,
};

use crate::{
    error::*,
};

/// Converts a C string to a &str.
///
/// If the given string is not encoded using UTF-8, this will fail
/// with RNP_ERROR_BAD_PARAMETERS.
///
/// SAFETY: path must not be NULL.
pub unsafe fn cstr_to_str<'a>(path: *const c_char)
                       -> Result<&'a str> {
    if let Ok(s) = unsafe { CStr::from_ptr(path) }.to_str() {
        Ok(s)
    } else {
        Err(RNP_ERROR_BAD_PARAMETERS)
    }
}

/// Converts a C string to a PathBuf.
///
/// XXX: Currently, if the given string is not encoded using UTF-8,
/// this will fail with RNP_ERROR_BAD_PARAMETERS.
///
/// SAFETY: path must not be NULL.
pub unsafe fn cstr_to_pathbuf(path: *const c_char)
                       -> Result<PathBuf> {
    if let Ok(p) = unsafe { CStr::from_ptr(path) }.to_str() {
        Ok(p.into())
    } else {
        Err(RNP_ERROR_BAD_PARAMETERS)
    }
}

/// Returns whether the certificate has secret key packets that
/// Sequoia does not understand.
///
/// Sequoia parses a Secret-Key or Secret-Subkey packet that it
/// cannot parse as a key, for instance one using a public key
/// algorithm that it does not know, as an unknown component.
/// [`Cert::is_tsk`] does not consider unknown components.
pub(crate) fn has_unknown_secret_keys(cert: &Cert) -> bool {
    cert.unknowns().any(|u| is_secret_key_tag(u.unknown().tag()))
}

fn is_secret_key_tag(tag: Tag) -> bool {
    matches!(tag, Tag::SecretKey | Tag::SecretSubkey)
}

/// Strips any secret key material from the certificate.
///
/// [`Cert::strip_secret_key_material`] strips the secret key
/// material from the keys, but leaves the unknown components alone,
/// and [`Cert::serialize`] writes them as they are.  If an unknown
/// component is a secret key packet (see
/// [`has_unknown_secret_keys`]), this also removes that component,
/// and the signatures that come with it.
///
/// This fails only if the certificate cannot be put together again
/// without those components.
pub(crate) fn strip_secret_key_material(cert: Cert) -> openpgp::Result<Cert> {
    let cert = cert.strip_secret_key_material();
    if ! has_unknown_secret_keys(&cert) {
        return Ok(cert);
    }

    // `Cert::into_packets` returns each unknown component followed
    // by its signatures.  The signatures that belong to no
    // component come last, after the last unknown component.  If
    // that is a secret key packet, they are removed, too.  They do
    // not verify against any component of the certificate.
    let mut in_secret_component = false;
    Cert::from_packets(cert.into_packets().filter(|p| match p {
        Packet::Unknown(u) if is_secret_key_tag(u.tag()) => {
            in_secret_component = true;
            false
        },
        Packet::Signature(_) => ! in_secret_component,
        _ => {
            in_secret_component = false;
            true
        },
    }))
}
