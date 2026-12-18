#!/usr/bin/env bash
set -euo pipefail
src=$(dirname "$0")
out=${1:?fresh directory under work}
mkdir "$out"
cp "$src/batch.rs" research/work-items/RE-009-i3910-checkpoint-rayon/record.rs "$out/"
sed '/^use std::io/,$d' research/work-items/RE-009-node115-abci-root-node-drop/probe.rs >"$out/allocator.rs"
export CARGO_TARGET_DIR=$PWD/$out/target
export RUSTFLAGS="-Cembed-bitcode=yes -Coverflow-checks=yes --remap-path-prefix=$PWD/=./"
cargo +1.95.0 build --offline --locked --release -j4 --manifest-path src/node115-db/checkpoint-hash/Cargo.toml -p node115-abci -p rayon
d=$CARGO_TARGET_DIR/release/deps
args=(+1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes)
rustc "${args[@]}" --crate-type rlib -Ccodegen-units=16 "$out/record.rs" -o "$out/librecord.rlib"
for lane in slot account contract; do
    rustc "${args[@]}" --test --cfg "$lane" -L dependency="$d" --extern rayon="$(echo "$d"/librayon-*.rlib)" \
        --extern node115_abci="$(echo "$d"/libnode115_abci-*.rlib)" --extern record="$out/librecord.rlib" \
        "$out/batch.rs" -o "$out/tests-$lane"
    "$out/tests-$lane" --test-threads=1
    for cg in 16; do
        sub=$out/$lane$cg
        mkdir "$sub"
        rustc "${args[@]}" --crate-type staticlib -Clto=thin -Cllvm-args=-import-instr-limit=400 -Cllvm-args=-inline-threshold=350 -Ccodegen-units=$cg --cfg "$lane" \
            -L dependency="$d" --extern rayon="$(echo "$d"/librayon-*.rlib)" \
            --extern node115_abci="$(echo "$d"/libnode115_abci-*.rlib)" \
            --extern record="$out/librecord.rlib" "$out/batch.rs" -o "$sub/libbatch.a"
        (cd "$sub"
         mapfile -t objects < <(ar t libbatch.a | grep '^libbatch\.batch\..*\.rcgu\.o$')
         test "${#objects[@]}" -gt 0
         ar x libbatch.a "${objects[@]}")
    done
done
