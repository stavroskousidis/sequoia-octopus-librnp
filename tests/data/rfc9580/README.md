Test vectors from RFC 9580, "OpenPGP", Appendix A.

`A.5.asc` is the Transferable Secret Key of Appendix A.5, "Sample
Locked Version 6 Secret Key", copied from the text of the RFC
(https://www.rfc-editor.org/rfc/rfc9580.txt) without the indentation.
Its primary key (Ed25519) and its subkey (X25519) are version 6 keys
whose secret key material is protected using AEAD (S2K usage octet
253) with AES-256 and OCB, and Argon2 with t = 1, p = 4 and m = 21,
that is 2 GiB of memory.  The passphrase is "correct horse battery
staple".  The key is a sample key that is published in the RFC.  Do
not use it for anything but tests.
