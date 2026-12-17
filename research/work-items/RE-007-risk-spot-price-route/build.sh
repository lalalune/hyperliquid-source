#!/usr/bin/env bash
set -eu
s=src/node115-risk-spot-price-route
out=$1
mkdir -p "$out"
cargo +1.95.0 build --offline --locked --release --manifest-path src/node115-risk-book-chain/Cargo.toml --target-dir "$out/target" -j 4 -q
rustc +1.95.0 --crate-type=rlib -O "$s/ext.rs" --out-dir "$out"
deps="$out/target/release/deps"
maps=("$deps"/libindexmap-*.rlib)
test "${#maps[@]}" = 1
args=(--edition=2021 -L "dependency=$deps" --extern "indexmap=${maps[0]}")
rustc +1.95.0 "${args[@]}" -Copt-level=3 -Ccodegen-units=1 -Coverflow-checks=yes --emit=obj --extern "ext=$out/libext.rlib" "$s/main.rs" --out-dir "$out"
rustc +1.95.0 "${args[@]}" --test "$s/main.rs" -o "$out/tests"
"$out/tests" --test-threads 1
