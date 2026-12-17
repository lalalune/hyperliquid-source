#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-004-token-address-115
manifest=research/work-items/RE-004-i3908-b19-wire-asset-and-scaled-product/harness/Cargo.toml
mkdir -p work
out=$(mktemp -d work/addr-map.XXXXXXXX)
target=x86_64-unknown-linux-gnu
rustc +1.95.0 -vV
python3 -c 'import sys, elftools; print(sys.version.split()[0], elftools.__version__)'
sha256sum "$p/address.rs" src/node115-base/src/l1_map.rs "${manifest%/*}/Cargo.lock"
RUSTFLAGS="-C save-temps" cargo +1.95.0 build --offline --locked --release --manifest-path "$manifest" --target "$target" --target-dir work/address8 -j 4
d=work/address8/$target/release/deps
libs=("$d"/libtikv_jemallocator-*.rlib)
test "${#libs[@]}" = 1
flags=(--edition 2024 -C opt-level=3 -C codegen-units=16 -C overflow-checks=yes -L "dependency=$d" --extern "tikv_jemallocator=${libs[0]}")
for build in first second; do
    mkdir "$out/$build"
    rustc +1.95.0 "${flags[@]}" --crate-type lib --emit=obj --out-dir "$out/$build" "$p/address.rs"
    python3 "$p/census.py" "$out/$build" "$@"
    mkdir "$out/$build/thin"
    rustc +1.95.0 "${flags[@]}" --cfg thin_probe -C lto=thin -C save-temps --out-dir "$out/$build/thin" "$p/address.rs"
    python3 "$p/thin.py" "$out/$build/thin" "$@"
done
rustc +1.95.0 "${flags[@]}" --test -o "$out/test" "$p/address.rs"
"$out/test" --test-threads=1
