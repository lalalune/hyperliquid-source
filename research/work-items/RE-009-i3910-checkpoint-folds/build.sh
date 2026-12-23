#!/usr/bin/env bash
set -euo pipefail
src=$(dirname "$0")
out=${1:?fresh directory under work}
mkdir "$out"
echo "266993296cf556d10ac6f4516786e25c915538c3d0eab2bc2d6395c0d706cd28  src/node115-db/checkpoint-hash/Cargo.lock" | sha256sum -c -
cp "$src/batch.rs" "$out/"
sed '/^use std::io/,$d' research/work-items/RE-009-node115-abci-root-node-drop/probe.rs >"$out/allocator.rs"
export CARGO_TARGET_DIR=$PWD/$out/target
export RUSTFLAGS="-Cembed-bitcode=yes -Coverflow-checks=yes --remap-path-prefix=$PWD/=./"
cargo +1.95.0 build --offline --locked --release -j4 --manifest-path src/node115-db/checkpoint-hash/Cargo.toml -p node115-abci -p rayon
d=$CARGO_TARGET_DIR/release/deps
args=(+1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes)
for lane in slot account contract; do
    rustc "${args[@]}" --test --cfg "$lane" -L dependency="$d" --extern rayon="$(echo "$d"/librayon-*.rlib)" \
        --extern node115_abci="$(echo "$d"/libnode115_abci-*.rlib)" \
        "$out/batch.rs" -o "$out/tests-$lane"
    "$out/tests-$lane" --test-threads=1
    for variant in owned borrowed; do
        sub=$out/$lane-$variant
        mkdir "$sub"
        if [[ $variant == owned ]]; then
            cp "$out/batch.rs" "$sub/"
        else
            sed 's/let lanes = right;/let lanes = \&right;/' "$out/batch.rs" >"$sub/batch.rs"
        fi
        cp "$out/allocator.rs" "$sub/"
        rustc "${args[@]}" --crate-type staticlib -Clto=thin -Ccodegen-units=16 --cfg "$lane" \
            -L dependency="$d" --extern rayon="$(echo "$d"/librayon-*.rlib)" \
            --extern node115_abci="$(echo "$d"/libnode115_abci-*.rlib)" \
            "$sub/batch.rs" -o "$sub/libbatch.a"
        (cd "$sub"
         mapfile -t objects < <(ar t libbatch.a | grep '^libbatch\.batch\..*\.rcgu\.o$')
         test "${#objects[@]}" -gt 0
         ar x libbatch.a "${objects[@]}"
         nm -S "${objects[@]}" | grep -E " [tT] .*5apply17h")
    done
done
