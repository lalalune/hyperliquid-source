#!/usr/bin/env bash
set -euo pipefail
src=$(cd "$(dirname "$0")" && pwd)
out=${1:?supply a fresh output directory under work/}
mkdir -p "$out"
export CARGO_TARGET_DIR="$(cd "$out" && pwd)/target"
export RUSTFLAGS="-Cembed-bitcode=yes -Coverflow-checks=yes"
cargo +1.95.0 build --offline --locked --release --manifest-path "$src/harness/Cargo.toml"
deps="$CARGO_TARGET_DIR/release/deps"
tokio_rlib=$(ls "$deps"/libtokio-*.rlib | head -n1)
jem_rlib=$(ls "$deps"/libtikv_jemallocator-*.rlib | head -n1)
flags=(-C opt-level=3 -C codegen-units=1 -C overflow-checks=yes -C lto=thin -C embed-bitcode=yes --edition=2024)

for run in a b; do
  rdir="$out/$run"
  mkdir -p "$rdir"
  rustc +1.95.0 --crate-name worker --crate-type rlib "$src/harness/worker.rs" "${flags[@]}" -o "$rdir/libworker.rlib"
  rustc +1.95.0 --crate-name blocking --crate-type rlib "$src/harness/replay.rs" "${flags[@]}" \
    -L dependency="$deps" -L "$rdir" \
    --extern tokio="$tokio_rlib" --extern worker="$rdir/libworker.rlib" \
    -o "$rdir/libblocking.rlib"
  rustc +1.95.0 --crate-name driver --crate-type bin "$src/harness/driver.rs" "${flags[@]}" -C save-temps \
    -L dependency="$deps" -L "$rdir" \
    --extern blocking="$rdir/libblocking.rlib" --extern worker="$rdir/libworker.rlib" \
    --extern tokio="$tokio_rlib" --extern tikv_jemallocator="$jem_rlib" \
    -o "$rdir/driver"
done

# Run unit tests on worker.rs
rustc +1.95.0 --edition=2024 --test "$src/harness/worker.rs" -o "$out/worker_tests"
"$out/worker_tests" --test-threads=1
