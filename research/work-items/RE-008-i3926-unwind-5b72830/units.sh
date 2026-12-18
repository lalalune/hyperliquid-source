#!/bin/bash
# Same collector, same dependency artifacts, five root codegen units.
set -eu
base=$1
out=$base/five
mkdir "$out"
src=research/work-items/RE-008-i3926-heartbeat-collect-5b72830
cp "$src/query9.rs" "$out/"
cp research/work-items/RE-001-node115-foundation-latency-status/src/main.rs "$out/status.rs"
dep="$base/out/release/deps"
flags=(--edition=2024 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=5 -Clto=thin -Csave-temps
       -Cllvm-args=-inline-threshold=100 -Cllvm-args=-import-instr-limit=60 -L dependency="$dep")
for name in base chrono tikv_jemallocator;do
    lib=("$dep"/lib"$name"-*.rlib)
    test "${#lib[@]}" = 1
    flags+=(--extern "$name=${lib[0]}")
done
rustc +1.95.0 "${flags[@]}" --out-dir "$out" "$out/query9.rs"
