#!/usr/bin/python3 -I
# Fork-only file. Master copy: stavroskousidis/pqc-octopus, packaging/octopus/.
#
# Compares the package built from sequoia-octopus-librnp.spec with Fedora's
# own sequoia-octopus-librnp, so that ours can take its place:
#
#   - ours is newer (dnf upgrades Fedora's to ours, and `dnf distro-sync`
#     goes back);
#   - every file of Fedora's outside /usr/share/doc, /usr/share/licenses
#     and /usr/lib/.build-id (which differs with every build) is in ours,
#     at the same path;
#   - ours provides the same capabilities as Fedora's (by name;
#     bundled(...) and the package's own name are left out);
#   - ours conflicts with and obsoletes the same packages.
#
# Requires are printed for information.
#
#   check-package.py OURS.rpm FEDORA.rpm
import subprocess
import sys

import rpm


def query(path, fmt):
    out = subprocess.run(["rpm", "-qp", "--qf", fmt, path], check=True,
                         capture_output=True, text=True).stdout
    return out


def deps(path, tag):
    out = subprocess.run(["rpm", "-qp", f"--{tag}", path], check=True,
                         capture_output=True, text=True).stdout
    return [line.strip() for line in out.splitlines() if line.strip()]


def names(entries, own_name):
    result = set()
    for entry in entries:
        name = entry.split()[0]
        if name.startswith("bundled(") or name == own_name:
            continue
        result.add(name)
    return result


def files(path):
    out = subprocess.run(["rpm", "-qpl", path], check=True,
                         capture_output=True, text=True).stdout
    return {line for line in out.splitlines()
            if line and not line.startswith(("/usr/share/doc/",
                                             "/usr/share/licenses/",
                                             "/usr/lib/.build-id"))}


def main():
    if len(sys.argv) != 3:
        sys.exit("usage: check-package.py OURS.rpm FEDORA.rpm")
    ours, fedora = sys.argv[1], sys.argv[2]
    failures = []

    nevr = "%{NAME} %{EPOCHNUM} %{VERSION} %{RELEASE}"
    o_name, *o_evr = query(ours, nevr).split()
    f_name, *f_evr = query(fedora, nevr).split()
    print(f"ours:   {o_name} {':'.join(o_evr)}")
    print(f"Fedora: {f_name} {':'.join(f_evr)}")
    if o_name != f_name:
        failures.append(f"name {o_name} is not {f_name}")
    if rpm.labelCompare(tuple(o_evr), tuple(f_evr)) <= 0:
        failures.append("ours is not newer than Fedora's")

    o_files, f_files = files(ours), files(fedora)
    print("files, Fedora's:", sorted(f_files))
    print("files, ours:    ", sorted(o_files))
    for missing in sorted(f_files - o_files):
        failures.append(f"Fedora's file {missing} is not in ours")

    for tag, rule in (("provides", "equal"), ("conflicts", "equal"),
                      ("obsoletes", "equal"), ("requires", "info")):
        o = names(deps(ours, tag), o_name)
        f = names(deps(fedora, tag), f_name)
        print(f"{tag}, Fedora's: {sorted(f)}")
        print(f"{tag}, ours:     {sorted(o)}")
        if rule == "equal" and f != o:
            failures.append(f"{tag} differ: Fedora's only {sorted(f - o)}, "
                            f"ours only {sorted(o - f)}")

    for failure in failures:
        print(f"FAIL: {failure}")
    print("check-package: ok" if not failures else "check-package: FAILED")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
