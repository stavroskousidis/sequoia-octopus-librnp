#!/usr/bin/python3 -I
# Fork-only file. Master copy: stavroskousidis/pqc-octopus, packaging/octopus/.
#
# Loads the librnp.so that is installed and says which library it is and
# which algorithms of RFC 9980 it reports as supported, the way Thunderbird
# asks (rnp_version_string_full, rnp_supports_feature with "public key
# algorithm" and RNP's names).
#
#   smoke.py LIBRARY octopus   passes if the library is the Octopus and
#                              supports all seven algorithms (IDs 30 to 36)
#   smoke.py LIBRARY rnp       passes if the library is not the Octopus
#                              (the answers are printed, not judged)
#   smoke.py LIBRARY any       prints the answers and always passes
import ctypes
import sys

# RNP's names, as in .github/interop/sq_interop.py. IDs: RFC 9980,
# section 2.1, Tables 1 and 2.
NAMES = {
    30: "ML-DSA-65+ED25519", 31: "ML-DSA-87+ED448",
    32: "SLH-DSA-SHAKE-128s", 33: "SLH-DSA-SHAKE-128f",
    34: "SLH-DSA-SHAKE-256s",
    35: "ML-KEM-768+X25519", 36: "ML-KEM-1024+X448",
}


def main():
    if len(sys.argv) != 3 or sys.argv[2] not in ("octopus", "rnp", "any"):
        sys.exit("usage: smoke.py LIBRARY octopus|rnp|any")
    path, expect = sys.argv[1], sys.argv[2]
    lib = ctypes.CDLL(path)
    lib.rnp_version_string_full.restype = ctypes.c_char_p
    lib.rnp_version_string_full.argtypes = []

    version = lib.rnp_version_string_full().decode()
    is_octopus = "+sequoia-openpgp-" in version
    print(f"{path}: {version}")
    ok = expect == "any" or is_octopus == (expect == "octopus")
    if not ok:
        print(f"FAIL: expected {expect}")

    # Thunderbird declares the function as optional; an older library
    # (Fedora's Octopus 1.11.1, for example) does not export it.
    try:
        lib.rnp_supports_feature.restype = ctypes.c_uint32
    except AttributeError:
        print("  rnp_supports_feature: not exported")
        if expect == "octopus":
            print("FAIL: rnp_supports_feature is not exported")
            ok = False
        print("smoke: ok" if ok else "smoke: FAILED")
        sys.exit(0 if ok else 1)
    lib.rnp_supports_feature.argtypes = [
        ctypes.c_char_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_bool)]

    for algo, name in NAMES.items():
        supported = ctypes.c_bool(False)
        rc = lib.rnp_supports_feature(b"public key algorithm",
                                      name.encode(), ctypes.byref(supported))
        print(f"  {algo} {name}: rc={rc:#x} supported={supported.value}")
        if expect == "octopus" and (rc != 0 or not supported.value):
            print(f"FAIL: {name} is not supported")
            ok = False

    print("smoke: ok" if ok else "smoke: FAILED")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
