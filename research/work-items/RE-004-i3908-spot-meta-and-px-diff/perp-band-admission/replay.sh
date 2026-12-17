#!/bin/bash
set -euo pipefail
q=$(dirname "$0")
d=$(dirname "$q")
mkdir -p work
tmp=$(mktemp -d work/perp-band.XXXXXXXX)
trap 'rm -rf "$tmp"' EXIT
python3 -B "$q/prove.py"
bash "$d/tier-admission/replay.sh" >"$tmp/tier"
diff -U0 --label prior --label replay "$d/tier-admission/offline.log" "$tmp/tier" || test $? -eq 1
cmp <(sed "/^+linked /d" "$tmp/tier") <(sed "/^+linked /d" "$d/tier-admission/offline.log")
grep -E '30004 |test result|tier replay' "$tmp/tier"
sha256sum "$tmp/tier" | cut -d' ' -f1
sha256sum artifacts/node/115/hl-node
