#!/usr/bin/env bash
# Run from the repository root. Static evidence only.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
export PYTHONDONTWRITEBYTECODE=1 OPENBLAS_NUM_THREADS=1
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
        export BUF_ALLOCATOR="$PWD/research/work-items/RE-009-i3910-arguments-proof/allocator.rs"
        bash "$p/build.sh" "$d"
        python3 -B "$p/objects.py" "$d" "$d/objects.json"
        python3 -B "$p/predict.py" "$d/objects.json" "$d/prediction.json"
        python3 -B "$p/references.py" "$d" "$d/records.json"
        for f in objects.json prediction.json records.json; do
            cmp "$d/$f" "$p/$f"
        done
        ;;
    *) echo "usage: replay.sh [--rebuild]" >&2; exit 2 ;;
esac
python3 -B "$p/replay.py"
python3 -B "$p/policy.py"
