#!/usr/bin/env bash
set -eu
p=research/work-items/RE-001-node115-foundation-pool
out=$1
j=$2
export CARGO_TARGET_DIR="$PWD/$out/deps"
d=$CARGO_TARGET_DIR/release/deps
cargo +1.95.0 test --manifest-path "$p/Cargo.toml" --offline --locked --release -j2
cat > "$out/driver.rs" <<'RS'
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() { pool::retain() }
RS
flags=(--edition=2024 -C opt-level=3 -C codegen-units=16 -C overflow-checks=yes
       -C save-temps --out-dir "$out" -L "dependency=$d" -L "dependency=$j")
rustc +1.95.0 --crate-name pool --crate-type rlib "${flags[@]}" -C embed-bitcode=yes \
    -C relocation-model=pic --extern "rayon_core=$(echo "$d"/librayon_core-*.rlib)" "$p/lib.rs"
rustc +1.95.0 --crate-name driver "${flags[@]}" -C lto=thin \
    --extern "tikv_jemallocator=$(echo "$j"/libtikv_jemallocator-*.rlib)" \
    --extern "pool=$out/libpool.rlib" "$out/driver.rs"
