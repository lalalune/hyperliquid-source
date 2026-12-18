#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
model=research/work-items/RE-004-spot-product-115/product.rs
jem=research/work-items/RE-004-i3908-b19-wire-asset-and-scaled-product/harness
mkdir -p work
out=$(mktemp -d work/record.XXXXXXXX)
rustc +1.95.0 -vV
python3 -c 'import sys,capstone,elftools; print(sys.version.split()[0],capstone.__version__,elftools.__version__)'
cat "$model" "$p/record.rs" > "$out/record.rs"
sha256sum "$model" "$p/record.rs" "$jem/Cargo.lock"
RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --locked --offline -j4 --target x86_64-unknown-linux-gnu --manifest-path "$jem/Cargo.toml" --target-dir work/address8
d=work/address8/x86_64-unknown-linux-gnu/release/deps
libs=("$d"/libtikv_jemallocator-*.rlib)
test "${#libs[@]}" = 1
flags=(--edition 2021 -C opt-level=3 -C codegen-units=4 -C overflow-checks=yes -L "dependency=$d" --extern "tikv_jemallocator=${libs[0]}" -C llvm-args=-threads=1)
for build in first second;do
    dir="$out/$build"
    mkdir "$dir"
    rustc +1.95.0 "${flags[@]}" -C lto=thin -C save-temps --out-dir "$dir" "$out/record.rs"
    find "$dir" -type f \( -name '*.bc' -o -name 'libtikv_jemalloc_sys-*.rlib' \) -delete
done
rustc +1.95.0 "${flags[@]}" --test "$out/record.rs" -o "$out/test"
"$out/test" --test-threads=1
python3 -B "$p/verify.py" "$out" "$@"
