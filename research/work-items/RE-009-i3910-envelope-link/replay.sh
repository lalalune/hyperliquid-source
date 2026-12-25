#!/usr/bin/env bash
# Run from the project root. Reads the node as data. Never starts the generated executables.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
: "${1:?new work directory}"
d=$(realpath -m "$1")
shift
case "$*" in
    --capture) test -d "$d/evidence"; shift ;;
    --positive-only) bash "$p/build.sh" "$d" vec3 | tee "$d.build.log" ;;
    '') bash "$p/build.sh" "$d" | tee "$d.build.log" ;;
    *) echo "Use OUT [--positive-only | --capture]" >&2; exit 2 ;;
esac
python3 -B "$p/capture_tx.py" "$d" "$@" | tee "$d.capture.log"
python3 -B "$p/trace_tx.py" "$d" | tee "$d.trace.log"
python3 -B "$p/predict_tx.py" "$d/evidence" | tee "$d.prediction.log"
python3 -B "$p/verify_tx.py" "$d/evidence" "$@" | tee "$d.verify.log"
cmp "$d/evidence/records.json" "$p/records.json"
cmp "$d/evidence/placed.bin" "$p/placed.bin"
