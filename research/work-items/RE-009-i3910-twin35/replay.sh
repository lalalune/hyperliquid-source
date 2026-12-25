#!/bin/bash
# From the repository root. No built or captured ELF is executed.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
export PYTHONDONTWRITEBYTECODE=1 OPENBLAS_NUM_THREADS=1
if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c "$p/INPUTS.sha256"
else
    shasum -a 256 -c "$p/INPUTS.sha256"
fi
case "$#" in
    0) ;;
    1)
        test "$1" = --rebuild
        d=$(mktemp -d)
        trap 'rm -rf "$d"' EXIT
        bash "$p/build.sh" "$d"
        bash "$p/typed.sh" "$d"
        python3 -B "$p/objects.py" "$d"
        python3 -B "$p/predict.py" "$d"
        python3 -B "$p/references.py" "$d"
        for f in prediction.json records.json message-record.json; do
            cmp "$d/$f" "$p/$f"
        done
        python3 -B - "$p/objects.json" "$d/objects.json" <<'PY'
import json
import sys

def signature(path):
    # Paths can change file, linkage and local symbols. Require every raw section,
    # field tuple and CFI byte and the three standard TypeIds to reproduce.
    ret = {}
    for tag, obj in json.load(open(path)).items():
        rows = {}
        for group in ("functions", "tables"):
            for key, item in obj[group].items():
                rows[group, key] = (item["raw"], [(f["offset"], f["kind"], f["addend"], f["position"])
                                                  for f in item["fields"]])
        ret[tag] = (rows, obj["cie"], obj["fde"], obj["typeid"] if tag != "post" else None)
    return ret

if signature(sys.argv[1]) != signature(sys.argv[2]):
    raise ValueError("compiler graph differs")
print("PASS rebuilt section bodies, field geometry, unwind, standard TypeIds and predictions")
PY
        ;;
    *) echo "usage: replay.sh [--rebuild]" >&2; exit 2 ;;
esac
python3 -B "$p/replay.py"
python3 -B "$p/policy.py"
