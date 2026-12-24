#!/usr/bin/env bash
set -euo pipefail
d=$(dirname "$0")
out=work/i3910both
mkdir -p "$out"
dep=research/work-items/RE-009-second-checkpoint-copy-115/home-error-cleanup
cargo +1.95.0 build -j4 --offline --locked --release --manifest-path "$dep/Cargo.toml" --target-dir work/i3910-vector/deps
rustc +1.95.0 -Vv
python3 -V
readelf --version | head -1
deps=work/i3910-vector/deps/release/deps
jem=("$deps"/libtikv_jemallocator-*.rlib)
for mode in a b;do
rustc +1.95.0 --edition=2021 -O -C overflow-checks=yes -C lto=thin -C codegen-units=16 -C link-arg=-Wl,--emit-relocs -L "dependency=$deps" --extern "tikv_jemallocator=${jem[0]}" "$d/probe.rs" -o "$out"/$mode
done
python3 -B "$d/check.py" "$out"
