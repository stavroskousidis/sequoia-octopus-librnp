# RFC 9980 patch series for Fedora 45's Thunderbird

Fork-only. Master copy: `stavroskousidis/pqc-octopus`, `packaging/thunderbird/`.
In `stavroskousidis/sequoia-octopus-librnp` (branch `pqc`),
`.github/packaging-thunderbird/` has every file of it except the patches,
for the CI job `thunderbird-rpm`, which makes the patches itself with
`make-series.sh` and checks them against `series.sha256`. (The patches
carry armored test keys, in which codespell finds "words"; so they stay
out of the Octopus fork rather than out of its spelling check.)

Work package P1b. Fedora's `thunderbird` package refuses v6 keys on import
and offers no post-quantum key generation, whatever `librnp.so` is
installed. This directory turns Fedora's own source package into one with
the Thunderbird patches of this project, so that Thunderbird uses the
post-quantum support of the Octopus package (`../octopus/`).

| File | What it is |
|---|---|
| `rfc9980-0001-X1a-….patch` to `rfc9980-0004-X2-….patch` | the series: the four commits X1a, X1b, X1c and X2 on `THUNDERBIRD_161_0_RELEASE` in the branch `pqc` of `stavroskousidis/thunderbird-desktop`, as `git format-patch` wrote them, without the fork-only commit (`AGENTS.md`). Paths are relative to Thunderbird's repository, that is to `comm/` of Mozilla's source tarball |
| `series.sha256` | the SHA-256 of each patch; `make-srpm.sh` and the CI job accept only these files |
| `series.env` | what the series is made from (repository, base and head commit) and for (Fedora's `thunderbird-161.0-1.fc45` and the SHA-256 of its spec) |
| `make-series.sh` | writes the series from a clone of the Thunderbird fork; the CI job checks its output against `series.sha256` |
| `thunderbird.spec.diff` | the change to Fedora's spec: release `%autorelease -e rfc9980` (so `161.0-1.rfc9980.fc45`), `Patch900` to `Patch903`, applied in `%prep` with `-d comm` and `-F 0` (no fuzz, unlike the spec's default of 2), and a `%changelog` entry |
| `make-srpm.sh` | makes the source package `thunderbird-161.0-1.rfc9980.fc45.src.rpm` from Fedora's `thunderbird-161.0-1.fc45.src.rpm` and the series (by default the patches next to it) |

## Make the source package

On Fedora 45, with `rpm-build`, `patch` and `dnf-plugins-core`:

    dnf download --source thunderbird-161.0-1.fc45
    packaging/thunderbird/make-srpm.sh thunderbird-161.0-1.fc45.src.rpm ~/rpmbuild

`make-srpm.sh` refuses any other source package or spec than the one the
series is made for. It prints the path of the new source package (about
1 GB, almost all of it Mozilla's source tarball and the language packs).

## Build it (`local`)

The binary packages are not built here: a full Thunderbird build takes
hours and much memory and disk. On a Fedora 45 machine, for example:

    sudo dnf builddep ~/rpmbuild/SRPMS/thunderbird-161.0-1.rfc9980.fc45.src.rpm
    rpmbuild --rebuild ~/rpmbuild/SRPMS/thunderbird-161.0-1.rfc9980.fc45.src.rpm

or `mock -r fedora-45-x86_64 --rebuild …`, or a COPR build, which is SK's
to set up (nothing here is published). The build makes the same packages
as Fedora's, with release `1.rfc9980.fc45`, including
`thunderbird-librnp-rnp`; only `thunderbird` is needed. How to install it
next to the Octopus package and how to go back is P1c's guide.

The new user interface strings of the series (key wizard, one error
message) exist only in English (`en-US`), as Thunderbird adds new strings;
the language packs of Fedora's package do not have them, so Thunderbird
shows them in English in other languages.

## What the CI job `thunderbird-rpm` shows

On every pull request into `pqc` of the Octopus fork:

| Step | What it shows |
|---|---|
| The series is the Thunderbird fork's commits | `make-series.sh` on a fresh clone of `TB_REPOSITORY` at `TB_HEAD` writes exactly the files of `series.sha256`, with those checksums; prints where the fork's `pqc` is now (information) |
| Fedora's thunderbird | prints the versions of `thunderbird` in Fedora 45 and warns if the newest is not `FEDORA_NEVR`; downloads Fedora's source package `FEDORA_NEVR` |
| Make the source package with the series | `make-srpm.sh` with the patches just made: the spec is the recorded one, the spec change applies without fuzz, `rpmbuild -bs` makes `thunderbird-161.0-1.rfc9980.fc45.src.rpm` with the four patches |
| Its `%prep` applies the series without fuzz | `rpmbuild -bp --nodeps` of that source package: Fedora's own patches and the four patches apply, and `patch` reports no fuzz, offset or failed hunk for the four |
| The patched OpenPGP directories are the fork's | `comm/mail/extensions/openpgp`, `comm/mail/locales/en-US/messenger/openpgp` and `comm/mail/test/browser/openpgp` of the patched tree are identical, file for file, to those directories at `TB_HEAD` |

What it does not show: that Fedora's Thunderbird builds with the series and
runs with the Octopus package (`local`). The commits of the series are
tested by the Thunderbird job of the Octopus fork, started with the
Thunderbird fork's `pqc`, in Mozilla's build of the pinned
`THUNDERBIRD_161_0_RELEASE` with Mozilla's RNP and with the Octopus.

## When something changes

- A new commit in the Thunderbird fork's `pqc`: set `TB_HEAD`, run
  `make-series.sh <clone> packaging/thunderbird`, write `series.sha256`
  anew (`sha256sum rfc9980-*.patch`), add the new patch to
  `thunderbird.spec.diff` (`Patch90N` and its `%patch` line), and update
  the copy in the Octopus fork.
- A new `thunderbird` in Fedora 45 (the job warns): rebase the series on
  that release's tag in the Thunderbird fork, set `TB_BASE`,
  `FEDORA_NEVR` and `FEDORA_SPEC_SHA256`, and remake the spec diff against
  the new spec.
