#!/usr/bin/env bash
# New Linux compiler inputs only. No target artifact is read or executed.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
d=$1
mkdir -p "$d"
d=$(cd "$d" && pwd)
export PYTHONDONTWRITEBYTECODE=1 CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0
export OPENBLAS_NUM_THREADS=1 RAYON_NUM_THREADS=1 CARGO_BUILD_JOBS=1
sha256sum -c "$p/BUILD.sha256" --quiet
bash "$p/build.sh" "$d"
bash "$p/cases.sh" "$d/fixture" > "$d/markers.tsv"
cmp "$p/markers.tsv" "$d/markers.tsv"
python3 -B "$p/objects.py" "$d" "$d/objects.json"
cmp "$p/objects.json" "$d/objects.json"
echo 'PASS compiler objects, negative variants, marker fixture and all source pins'
