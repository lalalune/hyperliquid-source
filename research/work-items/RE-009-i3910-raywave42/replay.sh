#!/usr/bin/env bash
# Repository root. No checkout or registry writes.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
d=$(mktemp -d)
trap 'rm -f "$d/layouts.json" "$d/proposal.json"; rmdir "$d"' EXIT
digest() {
    if command -v sha256sum >/dev/null; then
        sha256sum "$@"
    else
        shasum -a 256 "$@"
    fi
}
(cd "$p" && digest -c MANIFEST.sha256)
digest -c "$p/INPUTS.sha256"
python3 -B "$p/project.py" "$d/layouts.json"
python3 -B "$p/forecast.py" "$d/layouts.json"
python3 -B "$p/verify.py" --proposal "$d/proposal.json"
python3 -B "$p/controls.py" "$d/layouts.json"
if [[ "$#" == 1 ]]; then cmp "$d/proposal.json" "$1"; fi
