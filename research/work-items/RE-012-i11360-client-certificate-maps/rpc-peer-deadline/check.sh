#!/bin/bash
set -euo pipefail
q=$(dirname "$0")
b=work/i11360/peer-deadline
mkdir -p "$b"
(cd "$q/../rpc-peer-warning" && sha256sum -c MANIFEST.sha256)
python3 -B "$q/deadline.py" >"$b/rows" 2>"$b/native" || { tail "$b/native"; exit 1; }
diff -u "$q/frames.log" "$b/rows"
diff -u "$q/native.txt" "$b/native"
echo '36 diagnostic releases and +5s deadlines passed; capacity, fractional carry, overflow and context sentinel controls passed'
