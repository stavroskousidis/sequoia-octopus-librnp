#!/bin/bash
# Fork-only file. Master copy: stavroskousidis/pqc-octopus, packaging/octopus/.
#
# Writes the two sources of sequoia-octopus-librnp.spec for the commit
# that is checked out, into the directory given as the first argument:
#
#   sequoia-octopus-librnp-<short>.tar.gz          git archive of HEAD
#   sequoia-octopus-librnp-<short>-vendor.tar.xz   cargo vendor --locked
#
# and prints the --define options that rpmbuild needs, one per line.
# Run it from the top of a clean checkout. It needs git, cargo, tar, xz.
set -euo pipefail

out=${1:?usage: make-sources.sh OUTDIR}
mkdir -p "$out"
out=$(cd "$out" && pwd)

if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
    echo "make-sources.sh: the checkout has changes; commit them first" >&2
    exit 1
fi

commit=$(git rev-parse HEAD)
short=${commit:0:7}
snapdate=$(TZ=UTC git log -1 --format=%cd --date=format-local:%Y%m%d HEAD)
name=sequoia-octopus-librnp
prefix=$name-$short

git archive --format=tar.gz --prefix="$prefix/" \
    -o "$out/$prefix.tar.gz" HEAD

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
tar -xzf "$out/$prefix.tar.gz" -C "$work"
(
    cd "$work/$prefix"
    # The vendor directory holds exactly what Cargo.lock names.
    cargo vendor --quiet --locked --versioned-dirs vendor > /dev/null
    git diff --no-index --exit-code "$OLDPWD/Cargo.lock" Cargo.lock
    tar -cJf "$out/$prefix-vendor.tar.xz" vendor
)

echo "--define=commit $commit"
echo "--define=snapdate $snapdate"
