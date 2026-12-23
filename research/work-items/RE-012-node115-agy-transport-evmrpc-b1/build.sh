#!/bin/sh
set -eu
P=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$P/../../.." && pwd)
OUT=${1:-"$ROOT/work/agy-transport-evmrpc-b1"}
mkdir -p "$OUT"

rustc +1.95.0 --edition=2024 -O --crate-type=rlib --crate-name=libc \
    "$P/libc_stub.rs" -o "$OUT/liblibc.rlib"
rustc +1.95.0 --edition=2024 -O --crate-type=rlib --crate-name=tikv_jemalloc_sys \
    "$P/tikv_jemalloc_sys.rs" -o "$OUT/libtikv_jemalloc_sys.rlib"
rustc +1.95.0 --edition=2021 -O --crate-type=rlib --crate-name=tikv_jemallocator \
    -L "dependency=$OUT" \
    --extern "tikv_jemalloc_sys=$OUT/libtikv_jemalloc_sys.rlib" \
    --extern "libc=$OUT/liblibc.rlib" \
    "$ROOT/src/node115-risk-spot-keyed-refresh/vendor/tikv-jemallocator-0.6.0/src/lib.rs" \
    -o "$OUT/libtikv_jemallocator.rlib"

FLAGS="+1.95.0 --edition=2024 -O -Ccodegen-units=1 -Coverflow-checks=yes"
rustc $FLAGS --crate-type=rlib \
    "$ROOT/research/work-items/RE-001-node115-connection-captures/shared.rs" \
    --out-dir "$OUT"

for mode in normal wrong; do
    rustc $FLAGS --crate-type=staticlib \
        --extern "shared=$OUT/libshared.rlib" \
        --extern "tikv_jemallocator=$OUT/libtikv_jemallocator.rlib" \
        -L "dependency=$OUT" \
        --cfg "$mode" \
        --emit=obj \
        "$ROOT/research/work-items/RE-001-node115-connection-reader-drops/frames.rs" \
        -o "$OUT/frames_$mode.o"
done

rustc +1.95.0 --crate-type=lib --edition=2021 -O -Ccodegen-units=1 -Coverflow-checks=yes \
    --emit=obj \
    "$ROOT/research/work-items/RE-011-node115-i3922-pair-a/response.rs" \
    -o "$OUT/response_normal.o"
rustc +1.95.0 --crate-type=lib --edition=2021 -O -Ccodegen-units=1 -Coverflow-checks=yes \
    --cfg unhinted --emit=obj \
    "$ROOT/research/work-items/RE-011-node115-i3922-pair-a/response.rs" \
    -o "$OUT/response_unhinted.o"
