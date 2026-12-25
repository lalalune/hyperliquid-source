#!/usr/bin/env bash
# From repository root, offline. No registry or checkout writes.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
digest() {
    if command -v sha256sum >/dev/null; then
        sha256sum "$@"
    else
        shasum -a 256 "$@"
    fi
}
(cd "$p"; digest -c MANIFEST.sha256)
digest -c "$p/INPUTS.sha256"
log=$(mktemp)
trap 'rm -f "$log"' EXIT
for part in bounds project forecast external place verify audit; do
    python3 -B "$p/$part.py" | tee -a "$log"
done
cmp "$p/replay.log" "$log"
