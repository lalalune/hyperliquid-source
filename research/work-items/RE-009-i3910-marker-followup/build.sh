#!/bin/bash
# Linux x86-64. Supply a fresh directory under work and optionally the original native archive directory.
set -euo pipefail
q=$(cd "$(dirname "$0")" && pwd)
root=$PWD
p=research/work-items/RE-009-i3910-marker-reference
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 RUSTUP_AUTO_INSTALL=0 PYTHONDONTWRITEBYTECODE=1
export OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 RAYON_NUM_THREADS=1
if [[ -n "${NATIVE_LIB_DIR:-}" ]]; then
    NATIVE_LIB_DIR=$(cd "$NATIVE_LIB_DIR" && pwd)
    export NATIVE_LIB_DIR
fi
python3 -B "$q/prepare.py" "${1:?fresh working directory}"
cd "$1/run"
for mode in natural untracked calibrated; do
    bash "$p/build.sh" work/old "$mode"
    python3 -B "$p/check.py" --folder work/old/results --binary work/old/target/release/marker-reference --capture "$mode"
done
python3 -B "$p/check.py" --folder work/old/results --self-test
bash "$q/sweep.sh" "$root"
bash "$q/repeat.sh" ../historical
python3 -B "$q/replay.py" --work work
