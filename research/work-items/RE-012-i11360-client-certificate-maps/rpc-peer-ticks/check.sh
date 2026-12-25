#!/bin/bash
set -euo pipefail
q=$(dirname "$0")
b=work/i11360/peer-ticks
mkdir -p "$b"
(cd "$q/../rpc-peer-suspend" && sha256sum -c MANIFEST.sha256)
python3 -B "$q/ticks.py" >"$b/rows" 2>"$b/native" || { tail "$b/native"; exit 1; }
diff -u "$q/frames.log" "$b/rows"
diff -u "$q/native.txt" "$b/native"
echo "36 resumed peer timer conversions and 15 boundary or corruption controls passed"
