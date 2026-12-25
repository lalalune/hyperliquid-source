#!/usr/bin/env bash
# Rebuild only the public, independently authored root visitor probes.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
mkdir "$1"
d=$(cd "$1" && pwd)
export CARGO_NET_OFFLINE=true RAYON_NUM_THREADS=1 CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0
rustc +1.95.0 -vV
for family in lists sets maps shapes enums; do
    src=research/work-items/RE-002-node115-elf-root-$family
    mkdir "$d/$family"
    bash "$src/build.sh" "$d/$family"
    python3 -B "$p/compiler.py" "$family" "$d/$family" "$d/$family.json"
    # Only private per-family build products.
    python3 -B - "$d/$family" <<'PY'
import shutil,sys
shutil.rmtree(sys.argv[1])
PY
done
cd "$d"
tar czf compiled.tgz ./*.json
