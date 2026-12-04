# Fork-only file. It is not part of the upstream series.
# Master copy: stavroskousidis/pqc-octopus, packaging/octopus/.
#
# Fedora 45 package of the Octopus from the integration branch `pqc` of
# stavroskousidis/sequoia-octopus-librnp, with RFC 9980 (Post-Quantum
# Cryptography in OpenPGP). It replaces Fedora's own sequoia-octopus-librnp
# under the same name, file and capabilities, so that `dnf swap` with
# thunderbird-librnp-rnp works as it does for Fedora's package.
#
# The Rust crates are bundled (Source1, made by make-sources.sh with
# `cargo vendor` from the branch's Cargo.lock), because the branch requires
# sequoia-openpgp 2.5.1 and Fedora 45 ships 2.4.2 (decision of 2026-12-03
# on Q8 in stavroskousidis/pqc-octopus).
#
# Build: .github/packaging/make-sources.sh writes both sources and prints
# the --define options for rpmbuild (README.md in this directory).

%bcond check 1

# The commit of `pqc` that is packaged, and the date of that commit
# (YYYYMMDD). make-sources.sh passes both.
%{!?commit: %global commit 0000000000000000000000000000000000000000}
%{!?snapdate: %global snapdate 19700101}
%global shortcommit %(c=%{commit}; echo ${c:0:7})

# Upstream's version in Cargo.toml.
%global upstream_version 1.11.1

# As in Fedora's package: librnp.so is loaded by Thunderbird by its path,
# it is not a library that other packages link against, so it provides no
# soname.
%global tb_plugindir %{_libdir}/thunderbird
%global __provides_exclude_from ^%{tb_plugindir}/.*\\.so$

Name:           sequoia-octopus-librnp
# A snapshot after the upstream release: sorts after Fedora's
# 1.11.1-N and before any 1.11.2 or later.
Version:        %{upstream_version}^%{snapdate}git%{shortcommit}
Release:        1.rfc9980%{?dist}
Summary:        Sequoia-based OpenPGP backend for Thunderbird, with RFC 9980

# The Octopus: LGPL-2.0-or-later. The rest: the bundled crates, from the
# license summary that %%cargo_license_summary prints in %%build (Linux,
# crypto-openssl, without development dependencies). The CI job compares
# that summary with license-summary.txt in this directory, so that a
# change of Cargo.lock that brings a new license makes the job fail until
# this field and the file are updated.
License:        %{shrink:
    LGPL-2.0-or-later AND
    Apache-2.0 AND
    BSD-3-Clause AND
    BSL-1.0 AND
    CDLA-Permissive-2.0 AND
    ISC AND
    MIT AND
    MPL-2.0 AND
    Unicode-3.0 AND
    (0BSD OR MIT OR Apache-2.0) AND
    (Apache-2.0 OR BSL-1.0) AND
    (Apache-2.0 OR ISC) AND
    (Apache-2.0 OR ISC OR MIT) AND
    (Apache-2.0 OR ISC OR MIT-0) AND
    (Apache-2.0 OR MIT) AND
    (Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT) AND
    (BSD-2-Clause OR Apache-2.0 OR MIT) AND
    (MIT OR Apache-2.0 OR LGPL-2.1-or-later) AND
    (MIT OR LGPL-3.0-or-later) AND
    (MIT OR Zlib OR Apache-2.0) AND
    (Unlicense OR MIT)
}
URL:            https://github.com/stavroskousidis/sequoia-octopus-librnp/tree/pqc
Source0:        %{name}-%{shortcommit}.tar.gz
Source1:        %{name}-%{shortcommit}-vendor.tar.xz

BuildRequires:  cargo-rpm-macros >= 26
BuildRequires:  gcc
BuildRequires:  clang-devel
BuildRequires:  capnproto
# bzip2-sys links the system's libbz2 when pkg-config finds it, instead of
# compiling its bundled copy.
BuildRequires:  pkgconfig(bzip2)
BuildRequires:  pkgconfig(openssl)
BuildRequires:  pkgconfig(sqlite3)

# The OpenPGP backend that Thunderbird loads as librnp.so, as in Fedora's
# package: Fedora's thunderbird requires thunderbird-librnp(x86-64) (or
# librnp(x86-64)), and its two providers, this package and
# thunderbird-librnp-rnp, each conflict with the capability, so only one
# is installed. rpm ignores a package's conflict with itself.
Requires:       thunderbird%{?_isa}
Provides:       thunderbird-librnp
Provides:       thunderbird-librnp%{?_isa}
Conflicts:      thunderbird-librnp%{?_isa}

%description
The Octopus reimplements the C interface of RNP, the OpenPGP library that
Thunderbird uses, with Sequoia. This build is the integration branch `pqc`
of stavroskousidis/sequoia-octopus-librnp: it adds the post-quantum
algorithms of RFC 9980 (ML-KEM and ML-DSA composites, SLH-DSA) in v6 keys,
and the ML-KEM-768+X25519 encryption subkey in v4 keys, the one v4 case
that RFC 9980, section 3.5 (Key Version Binding) allows. The cryptography
is sequoia-openpgp's, with the OpenSSL backend.

It replaces Fedora's sequoia-octopus-librnp. Thunderbird 161.0 without the
Thunderbird patch of the same project refuses every v6 key on import
(fingerprints longer than 40 characters, in
mail/extensions/openpgp/content/modules/RNP.sys.mjs), so of the
post-quantum keys it shows only a v4 key with an ML-KEM-768+X25519 subkey.

%prep
%autosetup -n %{name}-%{shortcommit} -p1 -a1
%cargo_prep -v vendor

%build
%cargo_build -n -f crypto-openssl
%{cargo_license_summary -n -f crypto-openssl}
%{cargo_license -n -f crypto-openssl} > LICENSE.dependencies
%{cargo_vendor_manifest}

%install
# %%cargo_build builds with the profile `rpm` (cargo-rpm-macros 26).
install -Dpm 0755 target/rpm/libsequoia_octopus_librnp.so \
    %{buildroot}%{tb_plugindir}/librnp.so

%if %{with check}
%check
%cargo_test -n -f crypto-openssl
%endif

%files
%license LICENSE.txt
%license LICENSE.dependencies
%license cargo-vendor.txt
%doc README.md NEWS
%{tb_plugindir}/librnp.so

%changelog
* Fri Dec 04 2026 Stavros Kousidis <fluppe2@users.noreply.github.com>
- First package of the integration branch pqc (RFC 9980); the version
  names the packaged commit
