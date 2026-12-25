#!/usr/bin/env bash
# Run from repository root. No registry, checkout or network writes.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
d=$(mktemp -d)
trap 'rm -f "$d"/{forecast,controls,verification}.log "$d/proposal.json"; rmdir "$d"' EXIT
digest() {
    if command -v sha256sum >/dev/null; then
        sha256sum "$@"
    else
        shasum -a 256 "$@"
    fi
}
(cd "$p"; digest -c MANIFEST.sha256)
digest -c "$p/INPUTS.sha256"
python3 -B "$p/forecast.py" | tee "$d/forecast.log"
cmp "$p/forecast.log" "$d/forecast.log"
python3 -B "$p/verify.py" --proposal "$d/proposal.json" | tee "$d/verification.log"
cmp "$p/verification.log" "$d/verification.log"
python3 -B "$p/controls.py" | tee "$d/controls.log"
cmp "$p/controls.log" "$d/controls.log"
if [[ $# == 1 ]]; then cmp "$d/proposal.json" "$1"; fi
