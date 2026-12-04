#!/bin/bash
# Fork-only file. Master copy: stavroskousidis/pqc-octopus, packaging/thunderbird/.
#
# Writes the patch series rfc9980-NNNN-*.patch for Fedora's thunderbird
# package into the directory given as the second argument, from a git
# repository of the Thunderbird fork (first argument) that has the commits
# TB_BASE and TB_HEAD of series.env (a partial clone is enough; missing
# objects are fetched on demand).
#
# One patch per commit after TB_BASE up to TB_HEAD, oldest first, without
# the commits whose subject starts with "fork:" (files that live only in
# the fork). The patches are git format-patch output, with paths relative
# to the top of the Thunderbird repository, that is to the directory comm/
# of Mozilla's source tarball; the spec applies them there with -d comm.
# The options fix everything that would otherwise depend on git's version
# or configuration, so that the output can be compared byte for byte.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=series.env
. "$here/series.env"

repo=${1:?usage: make-series.sh THUNDERBIRD-GIT-DIR OUTDIR}
out=${2:?usage: make-series.sh THUNDERBIRD-GIT-DIR OUTDIR}
mkdir -p "$out"
out=$(cd "$out" && pwd)

g() { git -C "$repo" -c core.abbrev=12 -c diff.noprefix=false \
          -c diff.mnemonicPrefix=false -c diff.algorithm=myers \
          -c diff.relative=false -c format.signature= "$@"; }

g merge-base --is-ancestor "$TB_BASE" "$TB_HEAD"

n=0
for c in $(g rev-list --reverse --no-merges "$TB_BASE..$TB_HEAD"); do
    subject=$(g log -1 --format=%s "$c")
    case "$subject" in
        fork:*) echo "make-series.sh: skipping $c ($subject)" >&2; continue ;;
    esac
    n=$((n + 1))
    f=$(g format-patch -1 "$c" --no-numbered --no-signature --no-renames \
            --full-index --binary --no-color --no-stat --no-notes \
            --start-number "$n" -o "$out")
    mv "$f" "$out/rfc9980-$(basename "$f")"
    echo "rfc9980-$(basename "$f")"
done
test "$n" -gt 0
