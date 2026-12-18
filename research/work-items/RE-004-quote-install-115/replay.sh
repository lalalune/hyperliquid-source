#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-004-quote-install-115
old=research/work-items/RE-004-quote-enable-115
base=research/work-items/RE-004-node115-schedule-request
jem=research/work-items/RE-004-i3908-b19-wire-asset-and-scaled-product/harness
mkdir -p work
out=$(mktemp -d work/quote-install.XXXXXXXX)
target=x86_64-unknown-linux-gnu
patch -s -o "$out/quote.rs" "$old/quote.rs" < "$p/install.patch"
patch -s -o "$out/map.rs" src/node115-base/src/l1_map.rs < "$old/map.patch"
rustc +1.95.0 -vV
(cd "$old" && sha256sum -c MANIFEST.sha256)
python3 -c 'import sys, elftools; print(sys.version.split()[0], elftools.__version__)'
(cd "$out" && sha256sum quote.rs map.rs)
sha256sum "$base/Cargo.lock" "$jem/Cargo.lock" src/node115-base/src/{time,l1_map}.rs
cargo +1.95.0 build --locked --offline -j 4 --release --manifest-path "$base/Cargo.toml" --target-dir work/ann12
RUSTFLAGS="-C save-temps" cargo +1.95.0 build --locked --offline -j 4 --release --manifest-path "$jem/Cargo.toml" --target "$target" --target-dir work/address8
d=work/ann12/release/deps
j=work/address8/$target/release/deps
chrono=("$d"/libchrono-*.rlib)
base_lib=("$d"/libnode115_base-*.rlib)
alloc=("$j"/libtikv_jemallocator-*.rlib)
test "${#chrono[@]}:${#base_lib[@]}:${#alloc[@]}" = 1:1:1
flags=(--edition 2024 -C opt-level=3 -C overflow-checks=yes -C codegen-units=16
       -L "dependency=$d" --extern "chrono=${chrono[0]}" --extern "node115_base=${base_lib[0]}"
       -L "dependency=$j" --extern "tikv_jemallocator=${alloc[0]}" -A dead_code)
for b in first second; do
    mkdir "$out/$b"
    rustc +1.95.0 "${flags[@]}" -C lto=thin -C llvm-args=-threads=1 -C save-temps --remap-path-prefix="$out"=quote -C embed-bitcode=yes --out-dir "$out/$b" "$out/quote.rs"
    find "$out/$b" \( -name "*.bc" -o -name "libtikv_jemalloc_sys-*.rlib" \) -delete
    python3 -B "$p/verify.py" "$out/$b" "$@"
    set --
done
rustc +1.95.0 "${flags[@]}" --test "$out/quote.rs" -o "$out/tests"
"$out/tests" --test-threads=1
