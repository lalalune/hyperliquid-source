#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
jem=research/work-items/RE-004-i3908-b19-wire-asset-and-scaled-product/harness
mkdir -p work
out=$(mktemp -d work/spot-map.XXXXXXXX)
rustc +1.95.0 -vV
python3 -c 'import sys,capstone,elftools; print(sys.version.split()[0],capstone.__version__,elftools.__version__)'
sha256sum "$p/map.rs" "$p/base.rs" "$p/tests.rs" "$jem/Cargo.lock"
RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --locked --offline -j4 --target x86_64-unknown-linux-gnu --manifest-path "$jem/Cargo.toml" --target-dir work/address8
d=work/address8/x86_64-unknown-linux-gnu/release/deps
libs=("$d"/libtikv_jemallocator-*.rlib)
test "${#libs[@]}" = 1
flags=(--edition 2021 -C opt-level=3 -C codegen-units=4 -C overflow-checks=yes -L "dependency=$d" --extern "tikv_jemallocator=${libs[0]}" -C llvm-args=-threads=1)
for build in first second; do
    dir="$out/$build"
    mkdir "$dir"
    rustc +1.95.0 "${flags[@]}" --crate-type rlib -o "$dir/libbase.rlib" "$p/base.rs"
    rustc +1.95.0 "${flags[@]}" --extern "base=$dir/libbase.rlib" -C lto=thin -C llvm-args=-inline-threshold=225 --crate-type=staticlib -o "$dir/libmap.a" "$p/map.rs"
    ar t "$dir/libmap.a" | grep -E '^libmap[.](map|libbase).*\.o$' > "$dir/members"
    while read -r obj; do
        ar p "$dir/libmap.a" "$obj" > "$dir/$obj"
    done < "$dir/members"
    unlink "$dir/libmap.a"
done
rustc +1.95.0 "${flags[@]}" --extern "base=$out/first/libbase.rlib" --test "$p/map.rs" -o "$out/test"
"$out/test" --test-threads=1
python3 -B "$p/verify.py" "$out" "$@"
