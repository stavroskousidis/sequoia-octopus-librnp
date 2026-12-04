# Interoperability with sq

Fork-only. Master copy: `stavroskousidis/pqc-octopus`,
`fork-files/sequoia-octopus-librnp/.github/interop/`.

`sq_interop.py` checks that the Octopus and `sq` understand each other's
keys, signatures and messages of RFC 9980. It loads the Octopus with
Python's `ctypes` and makes the calls that Thunderbird makes, and it runs
`sq` as a command. The CI job `interop` runs it on Fedora 45 with the
Octopus built with `crypto-openssl`, first with `sq` 1.5.1 built from
crates.io with `--locked` and `crypto-openssl`, then with Fedora 45's
`sq`.

    cargo build --no-default-features --features crypto-openssl
    python3 .github/interop/sq_interop.py \
        target/debug/libsequoia_octopus_librnp.so /path/to/sq [row ...]

The rows are the five signature algorithms of RFC 9980 with the ML-KEM
algorithm that Thunderbird pairs them with (30 with 35, 31 with 36, 32 with
35, 33 with 35, 34 with 36; all v6 keys), and `v4`, a v4 key with an
ML-KEM-768+X25519 encryption subkey (RFC 9980, section 3.5). For each row
the Octopus makes a key as Thunderbird's key wizard does, and `sq` makes one
with `sq key generate`; both are password-protected. For each key, cells:

| Cell | What is checked |
|---|---|
| `make` | the key is made |
| `import` | the other side reads it, both list the same fingerprints, versions and algorithms are those of the row |
| `unlock` | the Octopus unlocks every secret key with the password, and not with a wrong one |
| `oct-detached`, `oct-cleartext` | the Octopus signs, `sq verify` accepts the signature |
| `oct-encrypt` | the Octopus encrypts to the key and signs, as Thunderbird does; `sq decrypt` decrypts with the exported secret key and the password and verifies |
| `sq-detached`, `sq-cleartext` | `sq sign` signs, the Octopus verifies |
| `sq-encrypt` | `sq encrypt` encrypts to the key and signs; the Octopus decrypts and verifies; where the ML-KEM subkey is the certificate's only encryption key, it is the one used |
| `oct-encrypt-v1`, `sq-encrypt-v1` | row `v4` only: as `oct-encrypt` and `sq-encrypt`, with `data/seipdv1-only.asc` as a second recipient, so that the ML-KEM-768+X25519 subkey gets a v3 PKESK and the message is SEIPDv1 (RFC 9980, sections 3.5 and 4.3.1); checked in the message |

Every cell must pass; the exit status is 1 if one fails. The details under
each cell (packet versions and algorithms of signatures and messages, the
protection and the used recipient as the Octopus reports them) are
information.

`data/seipdv1-only.asc` is a synthetic v4 certificate (EdDSA primary key,
Cv25519 encryption subkey, no secret key material) whose Features
subpacket announces SEIPDv1 only, made once with `sequoia-openpgp` 2.5.1 by
`analysis/tools/i1a-seipdv1-cert` in `stavroskousidis/pqc-octopus`. Neither
`sq` nor the Octopus makes such a certificate.

Run it with nothing else using the same `HOME`: the script sets `HOME` and
`GNUPGHOME` to empty temporary directories, because the Octopus looks for a
GnuPG home and a Thunderbird profile. All keys and messages are synthetic
and are deleted at the end.
