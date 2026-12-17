#!/usr/bin/env bash
set -eu
p=research/work-items/RE-001-node115-foundation-blocking
out=$1
mkdir -p "$out"
echo 'fn main() { blocking::retain() }' > "$out/driver.rs"
for units in 64 8; do
    export CARGO_TARGET_DIR="$PWD/$out/deps-$units"
    export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$units
    cargo +1.95.0 build --manifest-path "$p/Cargo.toml" --offline --locked --release -j2
    d=$CARGO_TARGET_DIR/release/deps
    dir=$out/$units
    mkdir -p "$dir"
    flags=(--edition=2024 -C opt-level=3 -C codegen-units=4 -C overflow-checks=yes
           -C save-temps --out-dir "$dir" -L "dependency=$d")
    rustc +1.95.0 --crate-name blocking --crate-type rlib "${flags[@]}" -C embed-bitcode=yes \
        -C relocation-model=pic --extern "tokio=$(echo "$d"/libtokio-*.rlib)" "$p/lib.rs"
    rustc +1.95.0 --crate-name driver "${flags[@]}" -C lto=thin \
        --extern "blocking=$dir/libblocking.rlib" "$out/driver.rs"
done
cargo +1.95.0 test --manifest-path "$p/Cargo.toml" --offline --locked --release -j2
