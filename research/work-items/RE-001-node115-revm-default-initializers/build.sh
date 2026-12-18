#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
out=$1
export RAYON_NUM_THREADS=4
mkdir -p "$out/obj"
probe() {
    local src=$1 lock=$2 dep=$3
    shift 3
    cargo +1.95.0 build --release --locked --offline -j4 \
        --manifest-path "research/work-items/$lock/Cargo.toml" \
        --target-dir "$out/$src" --message-format=json -p "$dep" "$@" >"$out/$src.json"
    local args=()
    while read -r item; do args+=(--extern "$item"); done < <(
        python3 - "$out/$src.json" <<'PY'
import json, sys
for item in map(json.loads, open(sys.argv[1])):
    name = item.get("target", {}).get("name")
    if name in ("revm_interpreter", "tikv_jemallocator", "revm_precompile"):
        lib, = [f for f in item["filenames"] if f.endswith(".rlib")]
        print(name+"="+lib)
PY
    )
    rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Ccodegen-units=2 \
        -Clto=thin -Csave-temps -Clinker=true -L "dependency=$out/$src/release/deps" \
        --out-dir "$out/obj" "${args[@]}" "$p/$src.rs"
}
probe interpreter RE-002-node115-thinlto-wave2-census/w2b revm-interpreter \
    -p tikv-jemallocator --config "profile.release.package.revm-interpreter.codegen-units=8"
probe provider RE-002-node115-thinlto-wave3-census/w3_revm41 revm-precompile
