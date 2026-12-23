#!/usr/bin/env bash
set -euo pipefail
src=$(dirname "$0")
out=${1:?fresh directory under work}
mkdir "$out"
cp "$src/batch.rs" "$out/"
sed '/^use std::io/,$d' research/work-items/RE-009-node115-abci-root-node-drop/probe.rs >"$out/allocator.rs"
cp research/work-items/RE-009-i3923-abci-lthash-entry-link/Cargo.{toml,lock} "$out/"
echo "0cea0cd8013d2188b8fb8943e3341d096e80edf787261c4cb9400df901e6a71d  $out/Cargo.lock" | sha256sum -c -
echo "266993296cf556d10ac6f4516786e25c915538c3d0eab2bc2d6395c0d706cd28  src/node115-db/checkpoint-hash/Cargo.lock" | sha256sum -c -
cargo +1.95.0 build --release --offline --locked -j4 -p blake3 --manifest-path "$out/Cargo.toml" --target-dir "$out/b3"
RUSTFLAGS="-Cembed-bitcode=yes -Coverflow-checks=yes --remap-path-prefix=$PWD/=./" \
    cargo +1.95.0 build --offline --locked --release -j4 --manifest-path src/node115-db/checkpoint-hash/Cargo.toml \
    -p node115-abci -p rayon --target-dir "$out/target"
d=$out/target/release/deps
b=$out/b3/release/deps
args=(+1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -L dependency="$d" -L dependency="$b"
      --extern rayon="$(echo "$d"/librayon-*.rlib)" --extern blake3="$(echo "$b"/libblake3-*.rlib)")
for lane in slot account contract; do
    sub=$out/$lane
    mkdir "$sub"
    rustc "${args[@]}" --cfg "$lane" --test --extern node115_abci="$(echo "$d"/libnode115_abci-*.rlib)" \
        "$out/batch.rs" -o "$sub/tests"
    RAYON_NUM_THREADS=2 "$sub/tests" --test-threads=1
    rustc "${args[@]}" --cfg "$lane" --crate-type staticlib -Clto=thin -Ccodegen-units=16 \
        "$out/batch.rs" -o "$sub/libbatch.a"
    (cd "$sub"
     mapfile -t objects < <(ar t libbatch.a | grep -E '^libbatch\.(batch\.|blake3-).*\.rcgu\.o$')
     test "${#objects[@]}" -gt 0
     ar x libbatch.a "${objects[@]}"
     nm -S "${objects[@]}" | grep -E ' [tT] .*(6encode|11expand_into|12consume_iter)17h')
done
