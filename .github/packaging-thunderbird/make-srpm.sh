#!/bin/bash
# Fork-only file. Master copy: stavroskousidis/pqc-octopus, packaging/thunderbird/.
#
# Makes the source package of Fedora's thunderbird with the RFC 9980 patch
# series from Fedora's own source package:
#
#   make-srpm.sh FEDORA-SRC-RPM TOPDIR [SERIES-DIR]
#
# FEDORA-SRC-RPM is Fedora's source package FEDORA_NEVR of series.env, for
# example from `dnf download --source thunderbird-161.0-1.fc45`. The script
# installs it into TOPDIR (an rpmbuild tree, created if missing), checks
# that its spec is the one thunderbird.spec.diff was made for, applies that
# diff without fuzz, copies the patches rfc9980-*.patch from SERIES-DIR
# (default: the directory of this script) into SOURCES after checking them
# against series.sha256, and builds the source package with rpmbuild -bs. It prints the path of the
# new source package. Building the binary packages from it (rpmbuild
# --rebuild, mock or COPR) is a separate step and takes hours.
# It needs rpm-build and patch.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=series.env
. "$here/series.env"

srpm=${1:?usage: make-srpm.sh FEDORA-SRC-RPM TOPDIR [SERIES-DIR]}
top=${2:?usage: make-srpm.sh FEDORA-SRC-RPM TOPDIR [SERIES-DIR]}
series=${3:-$here}
mkdir -p "$top"
top=$(cd "$top" && pwd)

# Exactly the patches of series.sha256, unchanged.
diff <(cd "$series" && ls rfc9980-*.patch) <(awk '{print $2}' "$here/series.sha256")
(cd "$series" && sha256sum --quiet -c "$here/series.sha256")

nevr=$(rpm -qp --qf '%{name}-%{version}-%{release}' "$srpm" 2>/dev/null)
if [ "$nevr" != "$FEDORA_NEVR" ]; then
    echo "make-srpm.sh: $srpm is $nevr, the series is made for $FEDORA_NEVR" >&2
    exit 1
fi

rpm -i --define "_topdir $top" "$srpm" 2> >(grep -v 'does not exist - using root' >&2)
spec=$top/SPECS/thunderbird.spec
echo "$FEDORA_SPEC_SHA256  $spec" | sha256sum --quiet -c -
patch --no-backup-if-mismatch -F 0 "$spec" < "$here/thunderbird.spec.diff" >&2
cp "$series"/rfc9980-*.patch "$top/SOURCES/"
rpmbuild -bs --define "_topdir $top" "$spec" >&2
ls "$top"/SRPMS/thunderbird-*.rfc9980.*.src.rpm
