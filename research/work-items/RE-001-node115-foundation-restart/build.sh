#!/usr/bin/env bash
set -eu
out=$1
deps=$2
mkdir -p "$out"
CARGO_TARGET_DIR="$PWD/$out/globals" CARGO_PROFILE_RELEASE_LTO=thin \
    CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true cargo +1.95.0 build --locked --release --offline \
    --manifest-path src/global-constants/Cargo.toml
globals="$out/globals/release/deps"
cat > "$out/driver.rs" <<'RS'
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    std::hint::black_box(paths::expand as fn(&str) -> String);
    std::hint::black_box(paths::restart_threshold as fn() -> u64);
}
RS
flags=(--edition=2024 -C opt-level=3 -C codegen-units=16 -C overflow-checks=yes -C save-temps
    --out-dir "$out" -L "dependency=$deps" -L "dependency=$globals")
rustc +1.95.0 --crate-name paths --crate-type rlib "${flags[@]}" -C embed-bitcode=yes -C relocation-model=pic \
    --extern "global_constants=$(echo "$globals"/libglobal_constants-*.rlib)" \
    --extern "integrated=$(echo "$deps"/libnode115_base-*.rlib)" \
    research/work-items/RE-001-node115-foundation-restart/lib.rs
rustc +1.95.0 --crate-name driver "${flags[@]}" -C lto=thin \
    --extern "tikv_jemallocator=$(echo "$deps"/libtikv_jemallocator-*.rlib)" \
    --extern "paths=$out/libpaths.rlib" "$out/driver.rs"
