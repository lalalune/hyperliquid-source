#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
jem=research/work-items/RE-004-i3908-b19-wire-asset-and-scaled-product/harness
mkdir -p work
out=$(mktemp -d work/spot-fold.XXXXXXXX)
rustc +1.95.0 -vV
python3 -c 'import sys,capstone,elftools; print(sys.version.split()[0],capstone.__version__,elftools.__version__)'
(cd "$p" && sha256sum controls.rs rows.rs)
sha256sum "$jem/Cargo.lock"
RUSTFLAGS="-C save-temps" cargo +1.95.0 build --quiet --release --locked --offline -j4 --target x86_64-unknown-linux-gnu --manifest-path "$jem/Cargo.toml" --target-dir work/address8
d=work/address8/x86_64-unknown-linux-gnu/release/deps
libs=("$d"/libtikv_jemallocator-*.rlib)
test "${#libs[@]}" = 1
flags=(--edition 2021 -C opt-level=3 -C codegen-units=4 -C overflow-checks=yes -L "dependency=$d" --extern "tikv_jemallocator=${libs[0]}" -C llvm-args=-threads=1)
for build in first second;do
    dir="$out/$build"
    mkdir "$dir"
    rustc +1.95.0 "${flags[@]}" --crate-type lib --emit=obj --out-dir "$dir" "$p/rows.rs"
done
mkdir "$out/negative"
rustc +1.95.0 "${flags[@]}" --cfg standalone --crate-type lib --emit=obj --out-dir "$out/negative" "$p/rows.rs"
rustc +1.95.0 "${flags[@]}" --test "$p/rows.rs" -o "$out/test"
"$out/test" --test-threads=1
python3 -B "$p/verify.py" "$out" "$@"
