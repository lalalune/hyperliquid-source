#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-004-spot-price-115
deps=research/work-items/RE-004-i3913-a-trial-rates
mkdir -p work
out=$(mktemp -d work/spot-price.XXXXXXXX)
rustc +1.95.0 -vV
python3 -c 'import sys,elftools; print(sys.version.split()[0],elftools.__version__)'
sha256sum "$p/price.rs" "$p/units.rs" "$deps/Cargo.lock" src/hl-node/vendor/rust_decimal-1.36.0/src/decimal.rs
cargo +1.95.0 build --manifest-path "$deps/Cargo.toml" -p fee_decimal --locked --offline --release -j 4 --target-dir "$out/deps"
d="$out/deps/release/deps"
decimal=("$d"/librust_decimal-*.rlib)
test "${#decimal[@]}" = 1
sysroot=$(rustc +1.95.0 --print sysroot)
commit=$(rustc +1.95.0 -Vv | sed -n "s/^commit-hash: //p")
opts=(--remap-path-prefix "$p/l1=l1" --remap-path-prefix "$sysroot/lib/rustlib/src/rust=/rustc/$commit" --edition 2021 -C opt-level=3 -C overflow-checks=yes -C codegen-units=16 -C llvm-args=-threads=1
      -L "dependency=$d" --extern "rust_decimal=${decimal[0]}")
for build in first second; do
    b="$out/$build"
    mkdir "$b"
    rustc +1.95.0 "${opts[@]}" --crate-type rlib "$p/units.rs" -o "$b/libunits.rlib"
    rustc +1.95.0 "${opts[@]}" --extern "units=$b/libunits.rlib" -C lto=thin -C save-temps --out-dir "$b" "$p/price.rs"
    python3 "$p/census.py" "$b" "$@"
    set --
done
rustc +1.95.0 "${opts[@]}" --extern "units=$b/libunits.rlib" --test "$p/price.rs" -o "$out/tests"
"$out/tests" --test-threads=1
