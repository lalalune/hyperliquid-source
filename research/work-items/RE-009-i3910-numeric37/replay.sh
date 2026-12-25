#!/usr/bin/env bash
# Start in the repository root. Default replay uses frozen compiler output.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
export PYTHONDONTWRITEBYTECODE=1 OPENBLAS_NUM_THREADS=1 CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1
export CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0
if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c "$p/BUILD.sha256" "$p/INPUTS.sha256"
else
    shasum -a 256 -c "$p/BUILD.sha256" "$p/INPUTS.sha256"
fi
case "$#" in
    0) ;;
    1)
        test "$1" = --rebuild
        d=$(mktemp -d)
        trap 'rm -rf "$d"' EXIT
        export TMPDIR="$d"
        bash "$p/build.sh" "$d"
        bash "$p/name-build.sh" "$d"
        bash research/work-items/RE-001-node115-thread-rng-draw-u32/build.sh "$d/draw" "$d/name-libs"
        bash "$p/cases.sh" "$d"
        python3 -B "$p/objects.py" "$d" "$d/objects.json"
        cmp "$p/objects.json" "$d/objects.json"
        python3 -B "$p/predict.py" "$d/objects.json" "$d/prediction.json"
        cmp "$p/prediction.json" "$d/prediction.json"
        python3 -B "$p/references.py" "$d" "$d/records.json"
        cmp "$p/records.json" "$d/records.json"
        ;;
    *) echo "usage: replay.sh [--rebuild]" >&2; exit 2 ;;
esac
python3 -B "$p/replay.py"
python3 -B "$p/policy.py"
