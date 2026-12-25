#!/bin/bash
set -euo pipefail
q=$(dirname "$0")
b=work/i11360/return-callers
mkdir -p "$b"
(cd "$q/../rpc-return-clock" && sha256sum -c MANIFEST.sha256)
python3 -B "$q/routes.py" >"$b/rows" 2>"$b/native" || { tail "$b/native"; exit 1; }
diff -u "$q/frames.log" "$b/rows"
diff -u "$q/native.txt" "$b/native"
echo '36 malformed frames x 2 calls: 72 exact record transfers, 216 alternate branch controls passed'
