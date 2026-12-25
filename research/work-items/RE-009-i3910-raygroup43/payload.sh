#!/usr/bin/env bash
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
mkdir "$1"
d=$(cd "$1" && pwd)
export CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1
rustc +1.95.0 -vV
for x in a b; do
    mkdir "$d/$x"
    rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=true -Aunexpected_cfgs \
        -Clto=thin -Ccodegen-units=16 --emit=obj --out-dir "$d/$x" \
        research/work-items/RE-009-node115-abci-root-node-drop/probe.rs
    python3 -B "$p/payload.py" "$d/$x" "$d/$x.json"
done
cmp "$d/a.json" "$d/b.json"
if test -e "$p/payload.json"; then cmp "$p/payload.json" "$d/a.json"; fi
sha256sum "$d"/{a,b}.json
