#!/usr/bin/env bash
# From the repository root. Leave out the directory to run only the static checks.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
export OPENBLAS_NUM_THREADS=1 PYTHONDONTWRITEBYTECODE=1
python3 -B "$p/inputs.py"
if [[ $# == 0 ]];then
    python3 -B "$p/check.py"
else
    bash "$p/build.sh" "$@"
    python3 -B "$p/check.py" "$1"
    for name in prediction.json predicted.bin records.json; do
        cmp "$p/$name" "$1/$name"
    done
fi
