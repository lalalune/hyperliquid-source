#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-004-deploy-pair-115
jem=research/work-items/RE-004-i3908-b19-wire-asset-and-scaled-product/harness
dep=src/node115-risk-spot-hold-reserve
proj=research/work-items/RE-004-spot-pair-115/projection.rs
mkdir -p work
out=$(mktemp -d work/deploy-pair.XXXXXXXX)
cp "$p/deploy.rs" "$out/deploy.rs"
sed -e 's/UnknownTokenId =/UnknownTokenId(usize) =/' \
    -e '/UnknownAsset(u64)/a\    Unknown(usize)=0x66, Huge(usize)=0x154, Forbidden(\&\x27static str)=0x191,' \
    "$jem/l1/src/err.rs" >"$out/err.rs"
rustc +1.95.0 -vV
python3 -c 'import sys,elftools; print(sys.version.split()[0],elftools.__version__)'
sha256sum "$p/deploy.rs" "$out/err.rs" "$proj" "$dep/Cargo.lock" "$jem/Cargo.lock"
RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --locked --offline -j4 --target x86_64-unknown-linux-gnu --manifest-path "$jem/Cargo.toml" --target-dir work/address8
RUSTFLAGS="-C embed-bitcode=yes" cargo +1.95.0 build --release --locked --offline -j4 --manifest-path "$dep/Cargo.toml" --target-dir work/spot14
d=work/address8/x86_64-unknown-linux-gnu/release/deps
libs=("$d"/libtikv_jemallocator-*.rlib)
b=work/spot14/release/deps
lib=("$b"/libindexmap-*.rlib)
test "${#libs[@]}:${#lib[@]}" = 1:1
flags=(--edition 2021 -C opt-level=3 -C overflow-checks=yes -L "dependency=$d" --extern "tikv_jemallocator=${libs[0]}" -L "dependency=$b" --extern "indexmap=${lib[0]}" -C llvm-args=-threads=1)
for build in first second; do
    dir="$out/$build"
    mkdir "$dir"
    rustc +1.95.0 "${flags[@]}" -C codegen-units=16 --crate-type rlib "$proj" -o "$dir/libprojection.rlib"
    rustc +1.95.0 "${flags[@]}" -C codegen-units=4 --extern projection="$dir/libprojection.rlib" -C lto=thin -C save-temps --remap-path-prefix="$out"=deploy --out-dir "$dir" "$out/deploy.rs"
    find "$dir" \( -name "*.bc" -o -name "libtikv_jemalloc_sys-*.rlib" \) -delete
    python3 "$p/census.py" "$dir" "$@"
    set --
done
rustc +1.95.0 "${flags[@]}" --extern projection="$dir/libprojection.rlib" --test "$out/deploy.rs" -o "$out/test"
"$out/test" --test-threads=1
