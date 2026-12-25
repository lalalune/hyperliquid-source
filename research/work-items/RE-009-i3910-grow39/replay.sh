#!/usr/bin/env bash
# From the repository root. Read the captured ELF as data only.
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
        export TMPDIR="$d"
        bash "$p/rebuild.sh" "$d"
        python3 -B "$p/predict.py" "$d/objects.json" "$d/prediction.json"
        cmp "$p/prediction.json" "$d/prediction.json"
        python3 -B "$p/references.py" "$d" "$d"
        cmp "$p/records.json" "$d/records.json"
        cmp "$p/nested.json" "$d/nested.json"
        ;;
    *) echo "usage: replay.sh [--rebuild]" >&2; exit 2 ;;
esac
python3 -B "$p/replay.py"
python3 -B "$p/policy.py"
