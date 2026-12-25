#!/usr/bin/env bash
# New Linux compiler output only. The captured image is never opened here.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1"
d=$(cd "$1" && pwd)
export PYTHONDONTWRITEBYTECODE=1 CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0
export OPENBLAS_NUM_THREADS=1 RAYON_NUM_THREADS=1 CARGO_BUILD_JOBS=1
sha256sum --quiet -c "$p/BUILD.sha256"
bash "$p/build.sh" "$d/build"
python3 -B "$p/objects.py" "$d/build" > "$d/objects.json"
python3 -B "$p/check_build.py" "$d/objects.json"
echo 'PASS 37 whole compiler sections and 755 build input hashes'
