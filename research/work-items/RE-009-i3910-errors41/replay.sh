#!/usr/bin/env bash
# Repository root, Linux x86-64. Fresh output only when doing the optional build.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
(cd "$here" && sha256sum --check --quiet MANIFEST.sha256)
sha256sum --check --quiet "$here/inputs.sha256"
sha256sum --check --quiet research/work-items/RE-009-i3910-tuple41/vendor.sha256
if test "$#" -gt 0; then
    bash "$here/compile.sh" "$1"
    cmp "$here/compiler.json" "$1/compiler.json"
    bash "$here/slots.sh" "$1"
    cmp "$here/slots.json" "$1/slots.json"
fi
python3 -B research/work-items/RE-009-i3910-traits35/verify.py
python3 -B "$here/verify.py"
