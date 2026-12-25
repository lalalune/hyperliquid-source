#!/usr/bin/env bash
set -euo pipefail
d=$(dirname "$0")
dep=research/work-items/RE-009-second-checkpoint-copy-115/home-error-cleanup
out=work/i3910-set
mkdir -p "$out"
cargo +1.95.0 build -j4 --offline --locked --release --manifest-path "$dep/Cargo.toml" --target-dir "work/i3910-vector/deps"
deps=work/i3910-vector/deps/release/deps
jem=("$deps"/libtikv_jemallocator-*.rlib)
test "${#jem[@]}" = 1
rustc +1.95.0 -Vv
for mode in default a b; do
    opts=()
    if [[ $mode != default ]]; then
        opts=(--cfg sized_free -L "dependency=$deps" --extern "tikv_jemallocator=${jem[0]}")
    fi
    rustc +1.95.0 --edition=2021 -O -C overflow-checks=yes -C lto=thin -C codegen-units=16 \
      -C link-arg=-Wl,--emit-relocs "${opts[@]}" "$d/probe.rs" -o "$out/$mode"
done
python3 -B "$d/compare.py" "$out"
