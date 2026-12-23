#!/bin/bash
set -euo pipefail
q=$(dirname "$0")
b=work/i11360/peer-warning
mkdir -p "$b"
(cd "$q/../rpc-return-callers" && sha256sum -c MANIFEST.sha256)
python3 -B "$q/warning.py" >"$b/rows" 2>"$b/native" || { tail "$b/native"; exit 1; }
diff -u "$q/frames.log" "$b/rows"
diff -u "$q/native.txt" "$b/native"
echo '36 warnings, 108 sink failures, 36 shortened lengths and 1 alternate global branch passed'
