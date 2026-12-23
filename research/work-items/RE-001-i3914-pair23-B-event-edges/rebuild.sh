#!/usr/bin/env bash
# Build the existing MIT adapter as Linux object code only. No external linker.
set -eu
out=${1:?supply a new output directory under work/}
case "$out" in work/*) ;; *) exit 2 ;; esac
mkdir "$out"
export CARGO_BUILD_JOBS=1
probe=research/work-items/RE-001-i3914-l1-shared-rebuild-uint-triple
vendor=src/node115-risk-spot-keyed-refresh/vendor
sys="$vendor/tikv-jemalloc-sys-0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7"
compile_rlib() {
  name=$1
  edition=$2
  shift 2
  rustc --crate-name "$name" --edition="$edition" --crate-type rlib --target x86_64-unknown-linux-gnu \
    --out-dir "$out" -L dependency="$out" -C opt-level=3 -C overflow-checks=yes --cap-lints allow "$@"
}
rustc -vV
compile_rlib libc 2021 src/net-utils/vendor/libc-0.2.191/src/lib.rs
compile_rlib tikv_jemalloc_sys 2018 "$sys/src/lib.rs" --cfg prefixed --extern libc="$out/liblibc.rlib"
compile_rlib tikv_jemallocator 2018 "$vendor/tikv-jemallocator-0.6.0/src/lib.rs" \
  --extern libc="$out/liblibc.rlib" --extern tikv_jemalloc_sys="$out/libtikv_jemalloc_sys.rlib"
compile_rlib candidate 2021 "$probe/candidate.rs"
rustc --crate-name driver --edition=2021 --crate-type staticlib --target x86_64-unknown-linux-gnu \
  -C lto=thin -C save-temps=yes -C opt-level=3 -C overflow-checks=yes -C codegen-units=1 \
  --cap-lints allow -L dependency="$out" --extern candidate="$out/libcandidate.rlib" \
  --extern tikv_jemallocator="$out/libtikv_jemallocator.rlib" "$probe/driver.rs" -o "$out/libdriver.a"
