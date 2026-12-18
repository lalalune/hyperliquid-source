#!/bin/bash
set -eu
pair=research/work-items/RE-008-i3926-heartbeat-pair-5a71d90
dir=$1
bash "$pair/build.sh" "$dir"
dep="$dir/out/release/deps"
flags=(--edition=2024 -Copt-level=3 -Coverflow-checks=yes -L dependency="$dep")
for name in base chrono tikv_jemallocator;do
 lib=("$dep"/lib"$name"-*.rlib)
 flags+=(--extern "$name=${lib[0]}")
done
for f in 25 10; do
 out="$dir/j$f"
 mkdir -p "$out"
 rustc +1.95.0 "${flags[@]}" -Ccodegen-units=5 -Clto=thin -Csave-temps \
   -Cllvm-args=-inline-threshold=275 -Cllvm-args=-cold-callsite-rel-freq=$f \
   -Cllvm-args=-inline-cold-callsite-threshold=100 -Cllvm-args=-inline-instr-cost=2 \
   -Cllvm-args=-inline-memaccess-cost=20 -Cllvm-args=-import-instr-limit=85 --out-dir "$out" "$dir/query9.rs"
done
# Force only the shared generic lookup into each callback. Leave alloc's
# reserve and iterator specializations to the ordinary cost model.
lookup='_ZN4base6l1_map18L1Map$LT$K$C$V$GT$3get17hc19904ac24da906aE'
for run in both pad; do
    cost=16
    threshold=120
    if test "$run" = pad; then cost=18; threshold=128; fi
    out="$dir/$run"
    mkdir -p "$out"
    rustc +1.95.0 "${flags[@]}" -Ccodegen-units=5 -Clto=thin -Csave-temps \
        "-Cllvm-args=-force-attribute=$lookup:alwaysinline" \
        -Cllvm-args=-inline-threshold=$threshold -Cllvm-args=-cold-callsite-rel-freq=25 \
        -Cllvm-args=-inline-cold-callsite-threshold=100 -Cllvm-args=-inline-instr-cost=2 \
        -Cllvm-args=-inline-memaccess-cost=$cost -Cllvm-args=-import-instr-limit=85 \
        --out-dir "$out" "$dir/query9.rs"
done
