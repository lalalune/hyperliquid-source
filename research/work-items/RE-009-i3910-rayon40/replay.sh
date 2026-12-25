#!/usr/bin/env bash
# From the repository root. Only Rust inputs are compiled. No captured code runs.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
export PYTHONDONTWRITEBYTECODE=1 OPENBLAS_NUM_THREADS=1
if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c "$p/BUILD.sha256" "$p/INPUTS.sha256" >/dev/null
    (cd "$p" && sha256sum -c prediction.log)
else
    shasum -a 256 -c "$p/BUILD.sha256" "$p/INPUTS.sha256" >/dev/null
    (cd "$p" && shasum -a 256 -c prediction.log)
fi
echo 'PASS build inputs and replay pins'
case "$#" in
    0) ;;
    1)
        test "$1" = --rebuild
        d=$(mktemp -d)
        trap 'rm -rf "$d"' EXIT
        export TMPDIR="$d"
        bash "$p/rebuild.sh" "$d"
        python3 -B "$p/predict.py" "$d/objects.json" > "$d/prediction.json"
        python3 -B "$p/check_build.py" "$d/objects.json" "$d/prediction.json"
        python3 -B "$p/references.py" "$d/build" "$d/records.json"
        cmp "$p/records.json" "$d/records.json"
        ;;
    *) echo "usage: replay.sh [--rebuild]" >&2; exit 2 ;;
esac
python3 -B "$p/check_build.py" "$p/objects.json" "$p/prediction.json"
python3 -B "$p/replay.py"
python3 -B "$p/policy.py"
for name in user-rows collect-joins holding-folder; do
    python3 -B "research/work-items/RE-002-node115-rayon-$name/verify.py" --controls
done
