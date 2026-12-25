#!/usr/bin/env bash
# Static replay without any compiler if no output directory is supplied.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
export OPENBLAS_NUM_THREADS=1 PYTHONDONTWRITEBYTECODE=1
python3 -B "$p/inputs.py"
if [[ $# = 0 ]]; then
    python3 -B "$p/check.py"
else
    out=$1
    bash "$p/build.sh" "$out"
    python3 -B "$p/predict.py" "$out"
    python3 -B "$p/capture.py" "$out"
    python3 -B "$p/check.py" "$out"
    for name in prediction.json predicted.bin records.json rejected.json; do
        cmp "$out/$name" "$p/$name"
    done
fi
