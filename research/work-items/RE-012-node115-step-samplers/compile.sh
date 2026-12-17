#!/bin/bash
set -euo pipefail
d=${1:-work/runtime-gossip-115}
for n in 106 107; do
    root="$d/build$n"
    dep="$root/release/deps"
    out="$root/sampler"
    mkdir -p "$out"
    lib() {
        local paths=("$dep"/lib"$1"-*.rlib)
        [[ ${#paths[@]} == 1 && -f "${paths[0]}" ]]
        printf '%s' "--extern=$1=${paths[0]}"
    }
    flags=(rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Crelocation-model=pie
        -Ldependency="$dep" "$(lib node115_base)" "$(lib global_constants)" "$(lib chrono)")
    "${flags[@]}" --crate-type=rlib --emit=obj -o "$out/steps.o" src/node-runtime/src/aux/steps.rs
    "${flags[@]}" --test -Clto=thin -Csave-temps -Ccodegen-units=2 --out-dir "$out" \
        --extern "node_runtime=$root/release/libnode_runtime.rlib" src/node-runtime/tests/step_samplers.rs
    "$out/step_samplers" --test-threads=1
    sha256sum "$out/steps.o" "$out/step_samplers"
done
