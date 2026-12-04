#!/usr/bin/env python3
"""Interoperability of the Octopus with sq for the keys of RFC 9980.

Fork-only file. Master copy: stavroskousidis/pqc-octopus,
fork-files/sequoia-octopus-librnp/.github/interop/sq_interop.py.

Usage:
    python3 sq_interop.py <librnp.so> <sq> [row ...]

<librnp.so> is the Octopus (target/debug/libsequoia_octopus_librnp.so).
<sq> is an sq binary with RFC 9980 support (sequoia-sq 1.5 or later).
Rows (default: all): 30 31 32 33 34 v4, see ROWS.

For every row a key is made twice: once by the Octopus, through the calls
that Thunderbird makes (RNP.genKey and RNP.addV4PQCEncryptionSubkey of the
patched Thunderbird), and once by sq. Each key is password-protected, as
Thunderbird's keys always are. Then, for both keys:

  import            the other side reads the key: the Octopus imports sq's
                    secret key, or sq inspects the Octopus's export; both
                    sides list the same fingerprints, and the versions and
                    algorithms are those of the row
  unlock            the Octopus unlocks the secret keys with the password,
                    and not with a wrong one
  oct-detached      the Octopus signs (detached), sq verifies
  oct-cleartext     the Octopus signs (cleartext), sq verifies
  oct-encrypt       the Octopus encrypts to the key and signs with it, as
                    Thunderbird does; sq decrypts with the secret key and the
                    password, and verifies
  sq-detached       sq signs (detached), the Octopus verifies
  sq-cleartext      sq signs (cleartext), the Octopus verifies
  sq-encrypt        sq encrypts to the key and signs with it; the Octopus
                    decrypts with the password and verifies

Every cell prints one line "CELL <origin>/<row>/<name> ok" or
"CELL <origin>/<row>/<name> FAIL <reason>", followed by indented details
(packet versions of the messages, fingerprints). The exit status is 1 if
any cell failed, 2 if the setup failed, else 0. Nothing is expected to
fail: a cell that cannot pass is a finding, not something to record here.

The keys and messages are synthetic and made in a temporary directory.
HOME and GNUPGHOME are set to empty directories before the library is
loaded, because the Octopus looks for a GnuPG home and a Thunderbird
profile.
"""

import base64
import ctypes
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from ctypes import (CFUNCTYPE, POINTER, byref, c_bool, c_char, c_char_p,
                    c_size_t, c_uint8, c_uint32, c_void_p)

RNP_LOAD_SAVE_PUBLIC_KEYS = 1 << 0
RNP_LOAD_SAVE_SECRET_KEYS = 1 << 1
RNP_KEY_EXPORT_ARMORED = 1 << 0
RNP_KEY_EXPORT_PUBLIC = 1 << 1
RNP_KEY_EXPORT_SECRET = 1 << 2
RNP_KEY_EXPORT_SUBKEYS = 1 << 3

PASSWORD = "interop test password"
PLAINTEXT = b"Testing RFC 9980 interoperability\n"

# Algorithm names as the Octopus reports them (rnp_key_get_alg).
NAMES = {
    22: "EDDSA", 18: "ECDH",
    30: "ML-DSA-65+ED25519", 31: "ML-DSA-87+ED448",
    32: "SLH-DSA-SHAKE-128s", 33: "SLH-DSA-SHAKE-128f",
    34: "SLH-DSA-SHAKE-256s",
    35: "ML-KEM-768+X25519", 36: "ML-KEM-1024+X448",
}

# Each row: the primary key's algorithm and version, the post-quantum
# encryption subkey's algorithm and version; how the Octopus makes it
# (Thunderbird's pairs, PQC_KEY_TYPES in RNP.sys.mjs, SK's answer 10b);
# how sq makes it.
ROWS = {
    "30": dict(primary=(30, 6), pq_sub=(35, 6),
               sq=["--profile", "rfc9580",
                   "--signing-algorithm", "mldsa65-ed25519",
                   "--encryption-algorithm", "mlkem768-x25519"]),
    "31": dict(primary=(31, 6), pq_sub=(36, 6),
               sq=["--profile", "rfc9580",
                   "--signing-algorithm", "mldsa87-ed448",
                   "--encryption-algorithm", "mlkem1024-x448"]),
    "32": dict(primary=(32, 6), pq_sub=(35, 6),
               sq=["--profile", "rfc9580",
                   "--signing-algorithm", "slhdsa128s",
                   "--encryption-algorithm", "mlkem768-x25519"]),
    "33": dict(primary=(33, 6), pq_sub=(35, 6),
               sq=["--profile", "rfc9580",
                   "--signing-algorithm", "slhdsa128f",
                   "--encryption-algorithm", "mlkem768-x25519"]),
    "34": dict(primary=(34, 6), pq_sub=(36, 6),
               sq=["--profile", "rfc9580",
                   "--signing-algorithm", "slhdsa256s",
                   "--encryption-algorithm", "mlkem1024-x448"]),
    # RFC 9980, section 3.5: the one v4 case, an ML-KEM-768+X25519
    # encryption subkey of a v4 key. The Octopus makes Thunderbird's "ECC"
    # key and adds the subkey; sq makes a v4 Cv25519 key with it (sq 1.5.1
    # refuses to add one to an existing v4 key).
    "v4": dict(primary=(22, 4), pq_sub=(35, 4),
               sq=["--profile", "rfc4880", "--cipher-suite", "cv25519",
                   "--encryption-algorithm", "mlkem768-x25519"]),
}


class Fail(Exception):
    pass


PASS_PROVIDER = CFUNCTYPE(c_bool, c_void_p, c_void_p, c_void_p, c_char_p,
                          POINTER(c_char), c_size_t)


class Lib:
    """The functions used here, with their C signatures (rnp.h of RNP 0.18.1)."""

    SIGNATURES = {
        "rnp_version_string_full": (c_char_p, []),
        "rnp_ffi_create": (c_uint32, [POINTER(c_void_p), c_char_p, c_char_p]),
        "rnp_ffi_destroy": (c_uint32, [c_void_p]),
        "rnp_ffi_set_pass_provider": (c_uint32, [c_void_p, PASS_PROVIDER, c_void_p]),
        "rnp_input_from_memory": (c_uint32, [POINTER(c_void_p), c_char_p, c_size_t, c_bool]),
        "rnp_input_destroy": (c_uint32, [c_void_p]),
        "rnp_output_to_memory": (c_uint32, [POINTER(c_void_p), c_size_t]),
        "rnp_output_memory_get_buf": (c_uint32, [c_void_p, POINTER(POINTER(c_uint8)), POINTER(c_size_t), c_bool]),
        "rnp_output_destroy": (c_uint32, [c_void_p]),
        "rnp_buffer_destroy": (None, [c_void_p]),
        "rnp_import_keys": (c_uint32, [c_void_p, c_void_p, c_uint32, POINTER(c_void_p)]),
        "rnp_locate_key": (c_uint32, [c_void_p, c_char_p, c_char_p, POINTER(c_void_p)]),
        "rnp_key_handle_destroy": (c_uint32, [c_void_p]),
        "rnp_key_export": (c_uint32, [c_void_p, c_void_p, c_uint32]),
        "rnp_key_get_fprint": (c_uint32, [c_void_p, POINTER(c_void_p)]),
        "rnp_key_get_alg": (c_uint32, [c_void_p, POINTER(c_void_p)]),
        "rnp_key_get_version": (c_uint32, [c_void_p, POINTER(c_uint32)]),
        "rnp_key_get_subkey_count": (c_uint32, [c_void_p, POINTER(c_size_t)]),
        "rnp_key_get_subkey_at": (c_uint32, [c_void_p, c_size_t, POINTER(c_void_p)]),
        "rnp_key_allows_usage": (c_uint32, [c_void_p, c_char_p, POINTER(c_bool)]),
        "rnp_key_have_secret": (c_uint32, [c_void_p, POINTER(c_bool)]),
        "rnp_key_is_protected": (c_uint32, [c_void_p, POINTER(c_bool)]),
        "rnp_key_unlock": (c_uint32, [c_void_p, c_char_p]),
        "rnp_key_lock": (c_uint32, [c_void_p]),
        "rnp_op_generate_create": (c_uint32, [POINTER(c_void_p), c_void_p, c_char_p]),
        "rnp_op_generate_subkey_create": (c_uint32, [POINTER(c_void_p), c_void_p, c_void_p, c_char_p]),
        "rnp_op_generate_set_userid": (c_uint32, [c_void_p, c_char_p]),
        "rnp_op_generate_set_curve": (c_uint32, [c_void_p, c_char_p]),
        "rnp_op_generate_set_expiration": (c_uint32, [c_void_p, c_uint32]),
        "rnp_op_generate_set_protection_password": (c_uint32, [c_void_p, c_char_p]),
        "rnp_op_generate_set_v6_key": (c_uint32, [c_void_p]),
        "rnp_op_generate_execute": (c_uint32, [c_void_p]),
        "rnp_op_generate_get_key": (c_uint32, [c_void_p, POINTER(c_void_p)]),
        "rnp_op_generate_destroy": (c_uint32, [c_void_p]),
        "rnp_op_sign_detached_create": (c_uint32, [POINTER(c_void_p), c_void_p, c_void_p, c_void_p]),
        "rnp_op_sign_cleartext_create": (c_uint32, [POINTER(c_void_p), c_void_p, c_void_p, c_void_p]),
        "rnp_op_sign_add_signature": (c_uint32, [c_void_p, c_void_p, POINTER(c_void_p)]),
        "rnp_op_sign_set_hash": (c_uint32, [c_void_p, c_char_p]),
        "rnp_op_sign_set_armor": (c_uint32, [c_void_p, c_bool]),
        "rnp_op_sign_execute": (c_uint32, [c_void_p]),
        "rnp_op_sign_destroy": (c_uint32, [c_void_p]),
        "rnp_op_encrypt_create": (c_uint32, [POINTER(c_void_p), c_void_p, c_void_p, c_void_p]),
        "rnp_op_encrypt_prefer_pqc_enc_subkey": (c_uint32, [c_void_p]),
        "rnp_op_encrypt_add_recipient": (c_uint32, [c_void_p, c_void_p]),
        "rnp_op_encrypt_add_signature": (c_uint32, [c_void_p, c_void_p, POINTER(c_void_p)]),
        "rnp_op_encrypt_set_aead": (c_uint32, [c_void_p, c_char_p]),
        "rnp_op_encrypt_set_cipher": (c_uint32, [c_void_p, c_char_p]),
        "rnp_op_encrypt_set_hash": (c_uint32, [c_void_p, c_char_p]),
        "rnp_op_encrypt_set_armor": (c_uint32, [c_void_p, c_bool]),
        "rnp_op_encrypt_execute": (c_uint32, [c_void_p]),
        "rnp_op_encrypt_destroy": (c_uint32, [c_void_p]),
        "rnp_op_verify_create": (c_uint32, [POINTER(c_void_p), c_void_p, c_void_p, c_void_p]),
        "rnp_op_verify_detached_create": (c_uint32, [POINTER(c_void_p), c_void_p, c_void_p, c_void_p]),
        "rnp_op_verify_execute": (c_uint32, [c_void_p]),
        "rnp_op_verify_get_signature_count": (c_uint32, [c_void_p, POINTER(c_size_t)]),
        "rnp_op_verify_get_signature_at": (c_uint32, [c_void_p, c_size_t, POINTER(c_void_p)]),
        "rnp_op_verify_signature_get_status": (c_uint32, [c_void_p]),
        "rnp_op_verify_signature_get_key": (c_uint32, [c_void_p, POINTER(c_void_p)]),
        "rnp_op_verify_get_protection_info": (c_uint32, [c_void_p, POINTER(c_void_p), POINTER(c_void_p), POINTER(c_bool)]),
        "rnp_op_verify_get_used_recipient": (c_uint32, [c_void_p, POINTER(c_void_p)]),
        "rnp_recipient_get_alg": (c_uint32, [c_void_p, POINTER(c_void_p)]),
        "rnp_op_verify_destroy": (c_uint32, [c_void_p]),
    }

    def __init__(self, path):
        self.dll = ctypes.CDLL(path)
        for name, (restype, argtypes) in self.SIGNATURES.items():
            f = getattr(self.dll, name)  # AttributeError: a missing function
            f.restype = restype
            f.argtypes = argtypes
            setattr(self, name, f)


def rc(code):
    return f"0x{code:08x}"


def call(what, code):
    if code:
        raise Fail(f"{what}: {rc(code)}")


def take_string(lib, ptr):
    s = ctypes.string_at(ptr.value).decode()
    lib.rnp_buffer_destroy(ptr)
    return s


# --- OpenPGP packets, read without any OpenPGP library -----------------------

def dearmor(data):
    """The binary content of the first armored block, or `data` itself."""
    m = re.search(rb"-----BEGIN PGP [A-Z ]+-----\r?\n(.*?)-----END PGP", data, re.S)
    if not m:
        return data
    body, seen_blank = [], False
    for line in m.group(1).replace(b"\r", b"").split(b"\n"):
        if not seen_blank:
            seen_blank = line.strip() == b""
            continue
        if line.startswith(b"=") or not line.strip():
            continue
        body.append(line.strip())
    return base64.b64decode(b"".join(body))


def packets(data):
    """(tag, body) of each top-level packet (RFC 9580, section 4.2). A packet
    with partial body lengths is the last one read; its body is what follows
    its first octet of length, enough for the version octets used here."""
    i = 0
    while i < len(data):
        c = data[i]
        if not c & 0x80:
            raise Fail(f"no OpenPGP packet at offset {i}")
        if c & 0x40:
            tag, l0 = c & 0x3F, data[i + 1]
            if l0 < 192:
                n, hdr = l0, 2
            elif l0 < 224:
                n, hdr = ((l0 - 192) << 8) + data[i + 2] + 192, 3
            elif l0 == 255:
                n, hdr = struct.unpack(">I", data[i + 2:i + 6])[0], 6
            else:
                yield tag, data[i + 2:]
                return
        else:
            tag, lt = (c >> 2) & 0x0F, c & 3
            if lt == 0:
                n, hdr = data[i + 1], 2
            elif lt == 1:
                n, hdr = struct.unpack(">H", data[i + 1:i + 3])[0], 3
            elif lt == 2:
                n, hdr = struct.unpack(">I", data[i + 1:i + 5])[0], 5
            else:
                yield tag, data[i + 1:]
                return
        yield tag, data[i + hdr:i + hdr + n]
        i += hdr + n


def message_summary(data):
    """The PKESK packets (version, algorithm) and the encrypted data packet
    (RFC 9580, sections 5.1 and 5.13) of a message."""
    out = []
    for tag, body in packets(dearmor(data)):
        if tag == 1:
            if body[0] == 3:
                out.append(f"PKESK v3 alg {body[9]}")
            elif body[0] == 6:
                n = body[1]
                out.append(f"PKESK v6 alg {body[2 + n]}")
            else:
                out.append(f"PKESK v{body[0]}")
        elif tag == 18:
            out.append(f"SEIPD v{body[0]}")
            break
        elif tag == 9:
            out.append("SED")
            break
    return ", ".join(out)


def signature_summary(data):
    """Version, public key algorithm and hash algorithm of each signature
    packet of a detached signature (RFC 9580, sections 5.2.3 and 5.2.4)."""
    return ", ".join(f"sig v{b[0]} alg {b[2]} hash {b[3]}"
                     for t, b in packets(dearmor(data)) if t == 2)


# --- The Octopus --------------------------------------------------------------

class Octopus:
    def __init__(self, lib):
        self.lib = lib
        self.ffi = c_void_p()
        call("rnp_ffi_create", lib.rnp_ffi_create(byref(self.ffi), b"GPG", b"GPG"))
        self.password_requests = 0

        def provide(ffi, ctx, key, context, buf, buf_len):
            self.password_requests += 1
            pw = PASSWORD.encode()
            if len(pw) + 1 > buf_len:
                return False
            ctypes.memmove(buf, pw + b"\0", len(pw) + 1)
            return True

        self._provider = PASS_PROVIDER(provide)  # keep a reference
        call("rnp_ffi_set_pass_provider",
             lib.rnp_ffi_set_pass_provider(self.ffi, self._provider, None))

    def input(self, data):
        inp = c_void_p()
        call("rnp_input_from_memory",
             self.lib.rnp_input_from_memory(byref(inp), data, len(data), True))
        return inp

    def output(self):
        out = c_void_p()
        call("rnp_output_to_memory", self.lib.rnp_output_to_memory(byref(out), 0))
        return out

    def output_bytes(self, out):
        buf, n = POINTER(c_uint8)(), c_size_t()
        call("rnp_output_memory_get_buf",
             self.lib.rnp_output_memory_get_buf(out, byref(buf), byref(n), False))
        return ctypes.string_at(buf, n.value)

    def locate(self, fpr):
        h = c_void_p()
        call(f"rnp_locate_key({fpr})",
             self.lib.rnp_locate_key(self.ffi, b"fingerprint", fpr.encode(), byref(h)))
        if not h.value:
            raise Fail(f"rnp_locate_key({fpr}): no key")
        return h

    def fpr(self, h):
        p = c_void_p()
        call("rnp_key_get_fprint", self.lib.rnp_key_get_fprint(h, byref(p)))
        return take_string(self.lib, p)

    def alg(self, h):
        p = c_void_p()
        call("rnp_key_get_alg", self.lib.rnp_key_get_alg(h, byref(p)))
        return take_string(self.lib, p)

    def version(self, h):
        v = c_uint32()
        call("rnp_key_get_version", self.lib.rnp_key_get_version(h, byref(v)))
        return v.value

    def allows(self, h, usage):
        b = c_bool()
        call("rnp_key_allows_usage",
             self.lib.rnp_key_allows_usage(h, usage.encode(), byref(b)))
        return b.value

    def subkeys(self, h):
        n = c_size_t()
        call("rnp_key_get_subkey_count",
             self.lib.rnp_key_get_subkey_count(h, byref(n)))
        out = []
        for i in range(n.value):
            s = c_void_p()
            call("rnp_key_get_subkey_at", self.lib.rnp_key_get_subkey_at(h, i, byref(s)))
            out.append(s)
        return out

    def keys(self, primary_fpr):
        """[(fingerprint, version, algorithm, usages)] of a certificate,
        primary key first."""
        h = self.locate(primary_fpr)
        out = []
        for k in [h] + self.subkeys(h):
            usages = [u for u in ("sign", "certify", "encrypt") if self.allows(k, u)]
            out.append((self.fpr(k), self.version(k), self.alg(k), usages))
            self.lib.rnp_key_handle_destroy(k)
        return out

    def import_keys(self, data):
        inp = self.input(data)
        js = c_void_p()
        try:
            call("rnp_import_keys", self.lib.rnp_import_keys(
                self.ffi, inp,
                RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS, byref(js)))
        finally:
            self.lib.rnp_input_destroy(inp)
        info = json.loads(take_string(self.lib, js))
        return [k["fingerprint"].upper() for k in info.get("keys", [])
                if k.get("public") != "none"]

    def export(self, primary_fpr, secret):
        h = self.locate(primary_fpr)
        out = self.output()
        flags = RNP_KEY_EXPORT_ARMORED | RNP_KEY_EXPORT_SUBKEYS
        flags |= RNP_KEY_EXPORT_SECRET if secret else RNP_KEY_EXPORT_PUBLIC
        try:
            call("rnp_key_export", self.lib.rnp_key_export(h, out, flags))
            return self.output_bytes(out)
        finally:
            self.lib.rnp_output_destroy(out)
            self.lib.rnp_key_handle_destroy(h)

    def _generate(self, op, userid, v6):
        lib = self.lib
        if userid is not None:
            call("rnp_op_generate_set_userid", lib.rnp_op_generate_set_userid(op, userid.encode()))
        call("rnp_op_generate_set_protection_password",
             lib.rnp_op_generate_set_protection_password(op, PASSWORD.encode()))
        call("rnp_op_generate_set_expiration", lib.rnp_op_generate_set_expiration(op, 0))
        if v6:
            call("rnp_op_generate_set_v6_key", lib.rnp_op_generate_set_v6_key(op))

    def generate(self, userid, primary_alg, sub_alg, sub_curve, v6):
        """RNP.genKey of the patched Thunderbird: a primary key and one
        subkey, both protected with the password. Returns the primary key's
        fingerprint."""
        lib = self.lib
        op = c_void_p()
        call("rnp_op_generate_create",
             lib.rnp_op_generate_create(byref(op), self.ffi, primary_alg.encode()))
        try:
            self._generate(op, userid, v6)
            call("rnp_op_generate_execute", lib.rnp_op_generate_execute(op))
            primary = c_void_p()
            call("rnp_op_generate_get_key", lib.rnp_op_generate_get_key(op, byref(primary)))
        finally:
            lib.rnp_op_generate_destroy(op)
        fpr = self.fpr(primary)
        try:
            self.add_subkey(primary, sub_alg, sub_curve, v6)
        finally:
            lib.rnp_key_handle_destroy(primary)
        return fpr

    def add_subkey(self, primary, alg, curve, v6):
        """The subkey part of RNP.genKey, and RNP.addV4PQCEncryptionSubkey:
        the primary key is unlocked around the generation."""
        lib = self.lib
        op = c_void_p()
        call(f"rnp_op_generate_subkey_create({alg})",
             lib.rnp_op_generate_subkey_create(byref(op), self.ffi, primary, alg.encode()))
        try:
            self._generate(op, None, v6)
            if curve is not None:
                call("rnp_op_generate_set_curve", lib.rnp_op_generate_set_curve(op, curve.encode()))
            call("rnp_key_unlock", lib.rnp_key_unlock(primary, PASSWORD.encode()))
            try:
                call("rnp_op_generate_execute (subkey)", lib.rnp_op_generate_execute(op))
            finally:
                lib.rnp_key_lock(primary)
        finally:
            lib.rnp_op_generate_destroy(op)

    def signing_key(self, primary_fpr):
        """The key Thunderbird signs with: a usable signing subkey if there
        is one, else the primary key."""
        h = self.locate(primary_fpr)
        for s in self.subkeys(h):
            if self.allows(s, "sign"):
                self.lib.rnp_key_handle_destroy(h)
                return s
            self.lib.rnp_key_handle_destroy(s)
        return h

    def sign(self, primary_fpr, data, cleartext):
        lib = self.lib
        key = self.signing_key(primary_fpr)
        inp, out, op = self.input(data), self.output(), c_void_p()
        try:
            call("rnp_key_unlock", lib.rnp_key_unlock(key, PASSWORD.encode()))
            create = lib.rnp_op_sign_cleartext_create if cleartext else lib.rnp_op_sign_detached_create
            call("rnp_op_sign_*_create", create(byref(op), self.ffi, inp, out))
            call("rnp_op_sign_set_hash", lib.rnp_op_sign_set_hash(op, b"SHA256"))
            call("rnp_op_sign_set_armor", lib.rnp_op_sign_set_armor(op, True))
            call("rnp_op_sign_add_signature", lib.rnp_op_sign_add_signature(op, key, None))
            call("rnp_op_sign_execute", lib.rnp_op_sign_execute(op))
            return self.output_bytes(out)
        finally:
            if op.value:
                lib.rnp_op_sign_destroy(op)
            lib.rnp_key_lock(key)
            lib.rnp_key_handle_destroy(key)
            lib.rnp_input_destroy(inp)
            lib.rnp_output_destroy(out)

    def encrypt_and_sign(self, recipient_fprs, signer_fpr, data):
        """As RNP.encryptAndOrSign: AES-256, SHA-256, no AEAD requested,
        the preference for post-quantum subkeys, armored."""
        lib = self.lib
        rcpts = [self.locate(f) for f in recipient_fprs]
        signer = self.signing_key(signer_fpr)
        inp, out, op = self.input(data), self.output(), c_void_p()
        try:
            call("rnp_op_encrypt_create", lib.rnp_op_encrypt_create(byref(op), self.ffi, inp, out))
            call("rnp_op_encrypt_prefer_pqc_enc_subkey", lib.rnp_op_encrypt_prefer_pqc_enc_subkey(op))
            for rcpt in rcpts:
                call("rnp_op_encrypt_add_recipient", lib.rnp_op_encrypt_add_recipient(op, rcpt))
            call("rnp_key_unlock", lib.rnp_key_unlock(signer, PASSWORD.encode()))
            call("rnp_op_encrypt_add_signature", lib.rnp_op_encrypt_add_signature(op, signer, None))
            call("rnp_op_encrypt_set_aead", lib.rnp_op_encrypt_set_aead(op, b"NONE"))
            call("rnp_op_encrypt_set_cipher", lib.rnp_op_encrypt_set_cipher(op, b"AES256"))
            call("rnp_op_encrypt_set_hash", lib.rnp_op_encrypt_set_hash(op, b"SHA256"))
            call("rnp_op_encrypt_set_armor", lib.rnp_op_encrypt_set_armor(op, True))
            call("rnp_op_encrypt_execute", lib.rnp_op_encrypt_execute(op))
            return self.output_bytes(out)
        finally:
            if op.value:
                lib.rnp_op_encrypt_destroy(op)
            lib.rnp_key_lock(signer)
            for h in rcpts + [signer]:
                lib.rnp_key_handle_destroy(h)
            lib.rnp_input_destroy(inp)
            lib.rnp_output_destroy(out)

    def verify(self, data, signature=None):
        """rnp_op_verify_create (inline, cleartext, encrypted) or
        rnp_op_verify_detached_create. Returns (result, output, [(status,
        fingerprint of the signing key)], protection, algorithm of the
        used recipient)."""
        lib = self.lib
        inp, op = self.input(data), c_void_p()
        sig = self.input(signature) if signature is not None else None
        out = self.output() if signature is None else None
        try:
            if signature is None:
                call("rnp_op_verify_create", lib.rnp_op_verify_create(byref(op), self.ffi, inp, out))
            else:
                call("rnp_op_verify_detached_create",
                     lib.rnp_op_verify_detached_create(byref(op), self.ffi, inp, sig))
            result = lib.rnp_op_verify_execute(op)
            n = c_size_t()
            call("rnp_op_verify_get_signature_count",
                 lib.rnp_op_verify_get_signature_count(op, byref(n)))
            sigs = []
            for i in range(n.value):
                s = c_void_p()
                call("rnp_op_verify_get_signature_at",
                     lib.rnp_op_verify_get_signature_at(op, i, byref(s)))
                status = lib.rnp_op_verify_signature_get_status(s)
                k = c_void_p()
                fpr = None
                if lib.rnp_op_verify_signature_get_key(s, byref(k)) == 0 and k.value:
                    fpr = self.fpr(k)
                    lib.rnp_key_handle_destroy(k)
                sigs.append((status, fpr))
            mode, cipher, valid = c_void_p(), c_void_p(), c_bool()
            protection = None
            if lib.rnp_op_verify_get_protection_info(op, byref(mode), byref(cipher), byref(valid)) == 0:
                protection = (take_string(lib, mode), take_string(lib, cipher), valid.value)
            used, used_alg = c_void_p(), None
            if lib.rnp_op_verify_get_used_recipient(op, byref(used)) == 0 and used.value:
                a = c_void_p()
                if lib.rnp_recipient_get_alg(used, byref(a)) == 0:
                    used_alg = take_string(lib, a)
            output = self.output_bytes(out) if out is not None else None
            return result, output, sigs, protection, used_alg
        finally:
            if op.value:
                lib.rnp_op_verify_destroy(op)
            lib.rnp_input_destroy(inp)
            if sig is not None:
                lib.rnp_input_destroy(sig)
            if out is not None:
                lib.rnp_output_destroy(out)

    def unlock_check(self, primary_fpr):
        """Every key with secret key material is protected, refuses a wrong
        password and unlocks with the right one."""
        h = self.locate(primary_fpr)
        checked = 0
        for k in [h] + self.subkeys(h):
            have, prot = c_bool(), c_bool()
            call("rnp_key_have_secret", self.lib.rnp_key_have_secret(k, byref(have)))
            if have.value:
                call("rnp_key_is_protected", self.lib.rnp_key_is_protected(k, byref(prot)))
                fpr = self.fpr(k)
                if not prot.value:
                    raise Fail(f"{fpr} is not protected")
                if self.lib.rnp_key_unlock(k, b"wrong password") == 0:
                    raise Fail(f"{fpr} unlocks with a wrong password")
                call(f"rnp_key_unlock({fpr})", self.lib.rnp_key_unlock(k, PASSWORD.encode()))
                call("rnp_key_lock", self.lib.rnp_key_lock(k))
                checked += 1
            self.lib.rnp_key_handle_destroy(k)
        if checked == 0:
            raise Fail("no secret key material")
        return checked


# --- sq -----------------------------------------------------------------------

class Sq:
    def __init__(self, path, workdir):
        self.path = path
        self.workdir = workdir
        self.password_file = os.path.join(workdir, "password")
        with open(self.password_file, "w") as f:
            f.write(PASSWORD)

    def run(self, *args, input=None):
        cmd = [self.path, "--home", "none", "--batch", "--password-file",
               self.password_file] + list(args)
        p = subprocess.run(cmd, input=input, capture_output=True, timeout=1800)
        if p.returncode != 0:
            raise Fail(f"sq {' '.join(args)}: exit {p.returncode}: "
                       + p.stderr.decode(errors="replace").strip().replace("\n", " | ")[-600:])
        return p

    def file(self, name, data):
        path = os.path.join(self.workdir, name)
        with open(path, "wb") as f:
            f.write(data)
        return path

    def fingerprints(self, path):
        """The fingerprints sq inspect lists, primary key first."""
        out = self.run("inspect", path).stdout.decode()
        return [f.upper() for f in re.findall(r"(?:Fingerprint|Subkey): ([0-9A-Fa-f]{40,64})", out)]


# --- The cells ----------------------------------------------------------------

class Runner:
    def __init__(self, lib, sq, v1_cert):
        self.lib = lib
        self.sq = sq
        self.v1_cert = v1_cert
        self.failed = 0
        self.passed = 0

    def v1_fpr(self, oct):
        """Imports the SEIPDv1-only certificate into the Octopus."""
        with open(self.v1_cert, "rb") as f:
            return oct.import_keys(f.read())[0]

    def cell(self, name, fn):
        try:
            details = fn() or []
        except Fail as e:
            self.failed += 1
            print(f"CELL {name} FAIL {e}", flush=True)
            return False
        self.passed += 1
        print(f"CELL {name} ok", flush=True)
        for d in details:
            print(f"    {d}", flush=True)
        return True

    def check_row(self, oct, primary_fpr, row, keys):
        """The versions and algorithms of a certificate as the Octopus lists
        them: the primary key's, and one encryption subkey of the row's
        post-quantum algorithm and version."""
        (palg, pver), (salg, sver) = row["primary"], row["pq_sub"]
        fpr, ver, alg, _ = keys[0]
        if fpr != primary_fpr:
            raise Fail(f"primary key {fpr}, expected {primary_fpr}")
        if (alg, ver) != (NAMES[palg], pver):
            raise Fail(f"primary key {alg} v{ver}, expected {NAMES[palg]} v{pver}")
        pq = [k for k in keys[1:] if k[2] == NAMES[salg] and "encrypt" in k[3]]
        if not pq:
            raise Fail(f"no {NAMES[salg]} encryption subkey")
        if any(k[1] != sver for k in pq):
            raise Fail(f"{NAMES[salg]} subkey of version {pq[0][1]}, expected {sver}")
        return [f"{f} v{v} {a} {'+'.join(u) or '-'}" for f, v, a, u in keys]

    def run_key(self, origin, rid, row):
        lib, sq = self.lib, self.sq
        tag = f"{origin}/{rid}"
        oct = Octopus(lib)
        state = {}

        def make():
            if origin == "octopus":
                userid = f"Octopus {rid} <octopus-{rid}@example.org>"
                palg, salg = row["primary"][0], row["pq_sub"][0]
                if rid == "v4":
                    fpr = oct.generate(userid, "EDDSA", "ECDH", "Curve25519", False)
                    h = oct.locate(fpr)
                    try:
                        oct.add_subkey(h, NAMES[salg], None, False)
                    finally:
                        lib.rnp_key_handle_destroy(h)
                else:
                    fpr = oct.generate(userid, NAMES[palg], NAMES[salg], None, True)
                state["fpr"] = fpr
                state["key"] = sq.file(f"{tag.replace('/', '-')}-key.asc", oct.export(fpr, True))
                state["cert"] = sq.file(f"{tag.replace('/', '-')}-cert.asc", oct.export(fpr, False))
            else:
                userid = f"sq {rid} <sq-{rid}@example.org>"
                key = os.path.join(sq.workdir, f"{tag.replace('/', '-')}-key.asc")
                sq.run("key", "generate", "--own-key", "--userid", userid,
                       "--new-password-file", sq.password_file,
                       "--cannot-authenticate", *row["sq"], "--output", key,
                       "--rev-cert", key + ".rev")
                cert = key.replace("-key.asc", "-cert.asc")
                sq.run("key", "delete", "--cert-file", key, "--output", cert)
                state["key"], state["cert"] = key, cert
            return [f"made by {origin}"]

        def import_():
            if origin == "octopus":
                # sq reads the Octopus's secret key and certificate.
                ours = [k[0] for k in oct.keys(state["fpr"])]
                for what in ("key", "cert"):
                    theirs = sq.fingerprints(state[what])
                    if sorted(theirs) != sorted(ours):
                        raise Fail(f"sq inspect of the {what} lists {theirs}, the Octopus {ours}")
                keys = oct.keys(state["fpr"])
            else:
                # The Octopus reads sq's secret key.
                theirs = sq.fingerprints(state["key"])
                with open(state["key"], "rb") as f:
                    imported = oct.import_keys(f.read())
                state["fpr"] = theirs[0]
                keys = oct.keys(state["fpr"])
                ours = [k[0] for k in keys]
                # The Octopus's import result has one entry per certificate.
                if sorted(theirs) != sorted(ours) or imported != [theirs[0]]:
                    raise Fail(f"sq inspect lists {theirs}, the Octopus {ours}, imported {imported}")
            return self.check_row(oct, state["fpr"], row, keys)

        def unlock():
            n = oct.unlock_check(state["fpr"])
            return [f"{n} secret keys protected and unlocked"]

        def oct_detached():
            data = sq.file(f"{tag.replace('/', '-')}-data", PLAINTEXT)
            sig = oct.sign(state["fpr"], PLAINTEXT, cleartext=False)
            sigf = sq.file(f"{tag.replace('/', '-')}-oct.sig", sig)
            sq.run("verify", "--signatures", "1", "--signer-file", state["cert"],
                   "--signature-file", sigf, data)
            return [signature_summary(sig)]

        def oct_cleartext():
            msg = oct.sign(state["fpr"], PLAINTEXT, cleartext=True)
            f = sq.file(f"{tag.replace('/', '-')}-oct-clear.asc", msg)
            p = sq.run("verify", "--signatures", "1", "--signer-file", state["cert"],
                       "--cleartext", f)
            if p.stdout.replace(b"\r\n", b"\n") != PLAINTEXT:
                raise Fail(f"sq verify output {p.stdout!r}")
            return []

        def oct_encrypt(v1=False):
            recipients = [state["fpr"]]
            if v1:
                recipients.append(self.v1_fpr(oct))
            msg = oct.encrypt_and_sign(recipients, state["fpr"], PLAINTEXT)
            summary = message_summary(msg)
            if v1:
                expect_v1(summary)
            f = sq.file(f"{tag.replace('/', '-')}-oct-enc{'-v1' if v1 else ''}.asc", msg)
            p = sq.run("decrypt", "--recipient-file", state["key"],
                       "--signatures", "1", "--signer-file", state["cert"], f)
            if p.stdout != PLAINTEXT:
                raise Fail(f"sq decrypt output {p.stdout!r}")
            return [summary]

        def sq_detached():
            data = sq.file(f"{tag.replace('/', '-')}-data", PLAINTEXT)
            sig = sq.run("sign", "--signer-file", state["key"], "--signature-file",
                         "-", data).stdout
            result, _, sigs, _, _ = oct.verify(PLAINTEXT, signature=sig)
            self.good(result, sigs, oct, state["fpr"])
            return [signature_summary(sig)]

        def sq_cleartext():
            data = sq.file(f"{tag.replace('/', '-')}-data", PLAINTEXT)
            msg = sq.run("sign", "--signer-file", state["key"], "--cleartext", data).stdout
            result, out, sigs, _, _ = oct.verify(msg)
            self.good(result, sigs, oct, state["fpr"])
            if out.replace(b"\r\n", b"\n") != PLAINTEXT:
                raise Fail(f"output {out!r}")
            return []

        def sq_encrypt(v1=False):
            data = sq.file(f"{tag.replace('/', '-')}-data", PLAINTEXT)
            extra = ["--for-file", self.v1_cert] if v1 else []
            msg = sq.run("encrypt", "--for-file", state["cert"], *extra,
                         "--signer-file", state["key"], data).stdout
            summary = message_summary(msg)
            if v1:
                expect_v1(summary)
            before = oct.password_requests
            result, out, sigs, protection, used = oct.verify(msg)
            if out != PLAINTEXT:
                raise Fail(f"rnp_op_verify_execute {rc(result)}, output {out!r}")
            self.good(result, sigs, oct, state["fpr"])
            # Where the post-quantum subkey is the certificate's only
            # encryption key (all of sq's keys), it is the one used.
            enc = [k for k in oct.keys(state["fpr"]) if "encrypt" in k[3]]
            if len(enc) == 1 and used != NAMES[row["pq_sub"][0]]:
                raise Fail(f"used recipient {used}")
            return [summary, f"protection {protection}", f"used recipient {used}",
                    f"password requests {oct.password_requests - before}"]

        def expect_v1(summary):
            """RFC 9980, section 3.5 and 4.3.1: with a SEIPDv1-only
            co-recipient, the ML-KEM-768+X25519 subkey of the v4 key gets a
            v3 PKESK and the message is SEIPDv1."""
            if f"PKESK v3 alg {row['pq_sub'][0]}" not in summary or "SEIPD v1" not in summary:
                raise Fail(f"not a v3 PKESK with SEIPDv1 for the subkey: {summary}")

        try:
            if not self.cell(f"{tag}/make", make):
                return
            if not self.cell(f"{tag}/import", import_):
                return
            for name, fn in [("unlock", unlock), ("oct-detached", oct_detached),
                             ("oct-cleartext", oct_cleartext), ("oct-encrypt", oct_encrypt),
                             ("sq-detached", sq_detached), ("sq-cleartext", sq_cleartext),
                             ("sq-encrypt", sq_encrypt)]:
                self.cell(f"{tag}/{name}", fn)
            if row["pq_sub"][1] == 4:
                self.cell(f"{tag}/oct-encrypt-v1", lambda: oct_encrypt(v1=True))
                self.cell(f"{tag}/sq-encrypt-v1", lambda: sq_encrypt(v1=True))
        finally:
            lib.rnp_ffi_destroy(oct.ffi)

    @staticmethod
    def good(result, sigs, oct, primary_fpr):
        """One signature or more, every one good and made by a key of the
        certificate."""
        if result:
            raise Fail(f"rnp_op_verify_execute: {rc(result)}")
        if not sigs:
            raise Fail("no signature")
        mine = {k[0] for k in oct.keys(primary_fpr)}
        for status, fpr in sigs:
            if status != 0 or fpr not in mine:
                raise Fail(f"signature status {rc(status)}, key {fpr}")


def main():
    if len(sys.argv) < 3:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    lib_path, sq_path = sys.argv[1], sys.argv[2]
    rows = sys.argv[3:] or list(ROWS)
    for r in rows:
        if r not in ROWS:
            print(f"unknown row {r}", file=sys.stderr)
            sys.exit(2)
    with tempfile.TemporaryDirectory(prefix="sq-interop-") as tmp:
        for d in ("home", "gnupg", "work"):
            os.mkdir(os.path.join(tmp, d), 0o700)
        os.environ["HOME"] = os.path.join(tmp, "home")
        os.environ["GNUPGHOME"] = os.path.join(tmp, "gnupg")
        try:
            lib = Lib(lib_path)
        except (OSError, AttributeError) as e:
            print(f"setup: {e}", file=sys.stderr)
            sys.exit(2)
        sq = Sq(sq_path, os.path.join(tmp, "work"))
        print(f"library: {lib.rnp_version_string_full().decode()}")
        print("sq: " + subprocess.run([sq_path, "version"], capture_output=True)
              .stderr.decode().strip().replace("\n", " | "))
        v1_cert = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data",
                               "seipdv1-only.asc")
        runner = Runner(lib, sq, v1_cert)
        for origin in ("octopus", "sq"):
            for rid in rows:
                runner.run_key(origin, rid, ROWS[rid])
        print(f"cells: {runner.passed} ok, {runner.failed} failed")
        sys.exit(1 if runner.failed else 0)


if __name__ == "__main__":
    main()
