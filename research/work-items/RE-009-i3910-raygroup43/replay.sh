#!/usr/bin/env bash
# Run from repository root. Reads immutable records, no live registry.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
d=$(mktemp -d)
trap 'rm -f "$d/proposal.json"; rmdir "$d"' EXIT
digest() {
    if command -v sha256sum >/dev/null; then
        sha256sum "$@"
    else
        shasum -a 256 "$@"
    fi
}
(cd "$p" && digest -c MANIFEST.sha256)
python3 -B "$p/forecast.py"
python3 -B "$p/positions.py"
python3 -B "$p/owners.py" "$d/proposal.json"
if [[ $# == 1 ]]; then cmp "$d/proposal.json" "$1"; fi
