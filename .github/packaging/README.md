# Fedora 45 package of the Octopus

Fork-only. Master copy: `stavroskousidis/pqc-octopus`, `packaging/octopus/`.

`sequoia-octopus-librnp.spec` builds the Octopus of the branch `pqc` as a
Fedora 45 package that takes the place of Fedora's own
`sequoia-octopus-librnp`:

- same name and capabilities, so that `dnf swap thunderbird-librnp-rnp
  sequoia-octopus-librnp` and back work as they do for Fedora's package
  (upstream's `README.md`, "Fedora");
- version `1.11.1^<date>git<commit>`, a snapshot after upstream's 1.11.1,
  so that it replaces Fedora's 1.11.1-N, and `dnf distro-sync
  sequoia-octopus-librnp` returns to Fedora's;
- release `1.rfc9980`, so that `rpm -q` shows which one is installed;
- the Rust crates bundled from `Cargo.lock` (Source1), because the branch
  requires `sequoia-openpgp` 2.5.1 and Fedora 45 ships 2.4.2;
- feature `crypto-openssl`, the shipping configuration; `%check` runs the
  unit tests with it;
- as in Fedora's package, `librnp.so` provides no soname, and the system's
  `libbz2` is linked instead of the copy bundled in `bzip2-sys`;
- the `License:` field from the license summary that
  `%cargo_license_summary` prints, recorded in `license-summary.txt`.

Build in a Fedora 45 system or container, from the top of a clean checkout
of the commit to package:

    dnf install rpm-build cargo-rpm-macros git-core cargo
    .github/packaging/make-sources.sh ~/rpmbuild/SOURCES > defines
    mapfile -t d < defines
    dnf builddep "${d[@]}" .github/packaging/sequoia-octopus-librnp.spec
    rpmbuild -ba "${d[@]}" .github/packaging/sequoia-octopus-librnp.spec

`make-sources.sh` writes the two sources (`git archive` of HEAD, and
`cargo vendor --locked`) and prints the `--define` options for the commit
and its date.

The CI job `rpm` does this on every pull request into `pqc` and then:

| Step | What it shows |
|---|---|
| Fedora's own packages | prints Fedora's spec and the capabilities and files of `thunderbird`, `thunderbird-librnp-rnp` and `sequoia-octopus-librnp` (information) |
| The license summary is the recorded one | the summary of this build equals `license-summary.txt`; if a change of `Cargo.lock` brings a new license, update that file and the `License:` field together |
| Compare with Fedora's package | `check-package.py`: ours is newer, has every file of Fedora's outside the documentation, provides, conflicts with and obsoletes the same capabilities |
| Swap RNP for this package | Thunderbird and RNP from Fedora, then `dnf swap thunderbird-librnp-rnp <our rpm>`; `rpm -V`; `smoke.py`: the installed `librnp.so` is the Octopus and reports the seven algorithms of RFC 9980 as supported |
| Interoperability | `.github/interop/sq_interop.py` against the installed library, with Fedora 45's `sq` |
| Roll back to RNP | `dnf swap sequoia-octopus-librnp thunderbird-librnp-rnp`; the file belongs to RNP's package again and is not the Octopus |
| Upgrade and back | Fedora's Octopus, `dnf upgrade <our rpm>`, then `dnf distro-sync sequoia-octopus-librnp` back to Fedora's |

In a pull request, GitHub checks out its test merge of the pull request
into `pqc`, so the commit in the package's version is that merge commit.

What the job does not show: Thunderbird itself with the installed package
(the Thunderbird job tests Mozilla's build with the library of the branch);
Fedora's Thunderbird with the Thunderbird patch; a COPR or mock build.
