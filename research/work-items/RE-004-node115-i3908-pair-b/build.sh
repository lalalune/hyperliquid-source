#!/bin/bash
# MIT. Run from repository root. Build only the Rust side of the locked probe.
set -euo pipefail
packet=research/work-items/RE-004-node115-i3908-pair-b
scratch=$PWD/work/i3908-pair-b
mkdir -p "$scratch"
export TMPDIR="$scratch" RUSTUP_AUTO_INSTALL=0 RUSTUP_NO_UPDATE_CHECK=1 CARGO_NET_OFFLINE=true
# Constrain rustc's jobserver as well as the sequential invocations.
cpu=$(python3 -B -c 'import os; print(min(os.sched_getaffinity(0)))')
out=$(mktemp -d "$scratch/build.XXXXXXXX")
d=research/work-items/RE-004-i3908-a-perp-amounts/harness
v=src/node115-risk-spot-keyed-refresh/vendor
compiler=(taskset -c "$cpu" rustc +1.95.0 --target x86_64-unknown-linux-gnu
          -Copt-level=3 -Coverflow-checks=on --out-dir "$out" -L "dependency=$out" --cap-lints allow)
compile_rlib() {
    local name=$1 edition=$2 source=$3
    shift 3
    "${compiler[@]}" --crate-type rlib --crate-name "$name" --edition "$edition" \
        -Clinker-plugin-lto -Ccodegen-units=256 "$source" "$@"
}
compile_rlib libc 2021 src/net-utils/vendor/libc-0.2.191/src/lib.rs
jem=(--cfg 'feature="default"' --cfg 'feature="background_threads_runtime_support"'
     --cfg 'feature="profiling"' --cfg 'feature="stats"' --extern "libc=$out/liblibc.rlib")
compile_rlib tikv_jemalloc_sys 2018 "$v"/tikv-jemalloc-sys-*/src/lib.rs --cfg prefixed "${jem[@]}"
compile_rlib tikv_jemallocator 2018 "$v"/tikv-jemallocator-0.6.0/src/lib.rs "${jem[@]}" \
    --extern "tikv_jemalloc_sys=$out/libtikv_jemalloc_sys.rlib"
compile_rlib node115_five_significant_digits 2021 src/node115-five-significant-digits/lib.rs
compile_rlib node115_quantity_preparation_adapter 2021 src/node115-quantity-preparation/lib.rs
compile_rlib assets_a_fold_l1 2021 "$d/l1/src/lib.rs" \
    --extern "node115_five_significant_digits=$out/libnode115_five_significant_digits.rlib" \
    --extern "node115_quantity_preparation_adapter=$out/libnode115_quantity_preparation_adapter.rlib"
"${compiler[@]}" --edition 2021 --crate-name assets_a_fold_bin --crate-type staticlib \
    -Clto=thin -Ccodegen-units=16 "$packet/probe.rs" \
    --extern "assets_a_fold_l1=$out/libassets_a_fold_l1.rlib" \
    --extern "tikv_jemallocator=$out/libtikv_jemallocator.rlib"
echo "$out/libassets_a_fold_bin.a"
