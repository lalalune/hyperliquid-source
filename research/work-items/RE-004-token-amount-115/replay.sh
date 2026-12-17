#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-004-token-amount-115
mkdir -p work
out=$(mktemp -d work/token-amount.XXXXXXXX)
rustc +1.95.0 -vV
python3 -c 'import sys, elftools; print(sys.version.split()[0], elftools.__version__)'
target=x86_64-unknown-linux-gnu
alloc=research/work-items/RE-004-i3908-b19-wire-asset-and-scaled-product/harness
maps=src/node115-risk-spot-hold-reserve
sha256sum "$p/amount.rs" "$alloc/Cargo.lock" "$maps/Cargo.lock"
RUSTFLAGS="-C save-temps" cargo +1.95.0 build -j 4 --locked --offline --release --manifest-path "$alloc/Cargo.toml" --target "$target" --target-dir work/address8
cargo +1.95.0 build -j 4 --locked --offline --release --manifest-path "$maps/Cargo.toml" --target-dir work/spot-pair-deps
d=work/address8/$target/release/deps
m=work/spot-pair-deps/release/deps
libs=("$d"/libtikv_jemallocator-*.rlib)
idx=("$m"/libindexmap-*.rlib)
test "${#libs[@]}" = 1
test "${#idx[@]}" = 1
flags=(--edition 2024 -C opt-level=3 -C codegen-units=1 -C overflow-checks=yes -L "dependency=$d" --extern "tikv_jemallocator=${libs[0]}" -L "dependency=$m" --extern "indexmap=${idx[0]}")
for build in first second; do
    mkdir "$out/$build"
    rustc +1.95.0 "${flags[@]}" --crate-type lib --emit=obj -o "$out/$build/amount.o" "$p/amount.rs"
    python3 "$p/census.py" "$out/$build" "$@"
done
rustc +1.95.0 "${flags[@]}" --test -o "$out/test" "$p/amount.rs"
"$out/test" --test-threads=1
