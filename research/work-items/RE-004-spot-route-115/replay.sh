#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
idx=src/node115-risk-spot-hold-reserve
jem=research/work-items/RE-004-i3908-b19-wire-asset-and-scaled-product/harness
mkdir -p work
out=$(mktemp -d work/paired-route.XXXXXXXX)
rustc +1.95.0 -vV
python3 -c 'import sys, capstone, elftools; print(sys.version.split()[0], capstone.__version__, elftools.__version__)'
(cd "$p" && sha256sum route.rs controls.rs)
sha256sum "$idx/Cargo.lock" "$jem/Cargo.lock"
RUSTFLAGS=-Cembed-bitcode=yes cargo +1.95.0 build --release --locked --offline -j4 --manifest-path "$idx/Cargo.toml" --target-dir work/pair-totals-deps
RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --locked --offline -j4 --target x86_64-unknown-linux-gnu --manifest-path "$jem/Cargo.toml" --target-dir work/address8
d=work/pair-totals-deps/release/deps
j=work/address8/x86_64-unknown-linux-gnu/release/deps
maps=("$d"/libindexmap-*.rlib)
libs=("$j"/libtikv_jemallocator-*.rlib)
test "${#maps[@]}" = 1 && test "${#libs[@]}" = 1 || exit 1
flags=(--remap-path-prefix "$p/=" --edition 2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=4
       -L "dependency=$d" -L "dependency=$j" --extern "indexmap=${maps[0]}" --extern "tikv_jemallocator=${libs[0]}")
for pass in first second; do
    mkdir "$out/$pass"
    rustc +1.95.0 "${flags[@]}" --crate-type lib --emit=obj --out-dir "$out/$pass" "$p/route.rs"
done
mkdir "$out/negative"
# Same-size control with the spot lookup before the size read.
sed '/    let size = input.size;/d; /let spot = m.spot(index as usize);/a\    let size = input.size;' "$p/route.rs" >"$out/negative/route.rs"
cp -r "$p/l1" "$out/negative/l1"
rustc +1.95.0 "${flags[@]}" --crate-type lib --emit=obj --out-dir "$out/negative" "$out/negative/route.rs"
rustc +1.95.0 "${flags[@]}" --test "$p/route.rs" -o "$out/tests"
"$out/tests" --test-threads=1
python3 -B "$p/verify.py" "$out" "$@"
