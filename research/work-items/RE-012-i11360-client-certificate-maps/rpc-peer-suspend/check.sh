#!/bin/bash
set -euo pipefail
q=$(dirname "$0")
b=work/i11360/peer-suspend
mkdir -p "$b"
(cd "$q/../rpc-peer-deadline" && sha256sum -c MANIFEST.sha256)
python3 -B "$q/suspend.py" >"$b/rows" 2>"$b/native" || { tail "$b/native"; exit 1; }
diff -u "$q/frames.log" "$b/rows"
diff -u "$q/native.txt" "$b/native"
echo "36 budget suspensions and timer reentries, 2 inner state controls passed"
