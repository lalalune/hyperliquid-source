#!/bin/bash
# Compile both probes into OUT; nothing is run. Usage (repository root): build.sh OUT
# finish_grow: libc 0.2.191, tikv-jemalloc-sys 0.6.1 (cfg prefixed, as its build script sets) and tikv-jemallocator
#   0.6.0 from the repository's vendored sources, plus probe/finish_grow/lib64.rs, as bitcode rlibs
#   (-C linker-plugin-lto, as cargo passes for lto = "thin"); main.rs linked with -C lto=thin and save-temps.
# chan: tokio 1.53.1 and tikv-jemallocator 0.6.0 built offline from the Cargo cache with the locked manifests of
#   RE-001-node115-foundation-blocking and RE-001-node115-foundation-occurrences (the recipe of
#   RE-002-node115-tokio-mpsc-receivers-link), then probe/chan/probe.rs with 16 codegen units and ThinLTO.
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
root=$(realpath "$packet/../../..")
out=$(realpath -m "${1:?usage: build.sh OUT}")
rm -rf "$out/fg" "$out/chan"; mkdir -p "$out/fg" "$out/chan"
vendor=$root/src/node115-risk-spot-keyed-refresh/vendor
sys=$vendor/tikv-jemalloc-sys-0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7
libc=$root/src/net-utils/vendor/libc-0.2.191
f=(-C opt-level=3 -C overflow-checks=on -C strip=debuginfo --cap-lints allow -L "$out/fg")
r=(--crate-type=rlib -C linker-plugin-lto)
cd "$out/fg"
rustc +1.95.0 "${f[@]}" "${r[@]}" --edition=2021 --crate-name=libc --cfg 'feature="std"' -o liblibc.rlib "$libc/src/lib.rs"
rustc +1.95.0 "${f[@]}" "${r[@]}" --edition=2018 --crate-name=tikv_jemalloc_sys --cfg prefixed \
    --extern libc=liblibc.rlib -o libtikv_jemalloc_sys.rlib "$sys/src/lib.rs"
rustc +1.95.0 "${f[@]}" "${r[@]}" --edition=2018 --crate-name=tikv_jemallocator --extern libc=liblibc.rlib \
    --extern tikv_jemalloc_sys=libtikv_jemalloc_sys.rlib -o libtikv_jemallocator.rlib "$vendor/tikv-jemallocator-0.6.0/src/lib.rs"
rustc +1.95.0 "${f[@]}" "${r[@]}" --edition=2021 --crate-name=lib64 -C codegen-units=1 -o liblib64.rlib \
    "$packet/probe/finish_grow/lib64.rs"
rustc +1.95.0 "${f[@]}" --edition=2021 --crate-type=bin --crate-name=app -C lto=thin -C save-temps \
    -C link-arg=-Wl,--unresolved-symbols=ignore-all --extern lib64=liblib64.rlib \
    --extern tikv_jemallocator=libtikv_jemallocator.rlib -o app "$packet/probe/finish_grow/main.rs"
cd "$root"
CARGO_TARGET_DIR="$out/chan/tokio" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=64 cargo +1.95.0 build --release --locked \
    --offline -j8 --manifest-path research/work-items/RE-001-node115-foundation-blocking/Cargo.toml
CARGO_TARGET_DIR="$out/chan/allocator" cargo +1.95.0 build --release --locked --offline -j8 \
    --manifest-path research/work-items/RE-001-node115-foundation-occurrences/Cargo.toml
d=$out/chan/tokio/release/deps; j=$out/chan/allocator/release/deps
tokio=("$d"/libtokio-*.rlib); allocator=("$j"/libtikv_jemallocator-*.rlib)
test "${#tokio[@]}" = 1 && test "${#allocator[@]}" = 1
mkdir -p "$out/chan/probe"
rustc +1.95.0 --edition=2024 --crate-name queueprobe -C opt-level=3 -C codegen-units=16 -C overflow-checks=yes \
    -C save-temps --out-dir "$out/chan/probe" -L "dependency=$d" -L "dependency=$j" -C lto=thin \
    --extern "tokio=${tokio[0]}" --extern "tikv_jemallocator=${allocator[0]}" "$packet/probe/chan/probe.rs"
