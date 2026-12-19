#!/usr/bin/env bash
# Builds the probe crate with codegen-units 3 and 4 and collects the objects written after ThinLTO.
set -euo pipefail
p=$(realpath "$(dirname "$0")")
out=$(realpath -m "${1:?output directory}")
mkdir -p "$out"
rustc +1.95.0 -Vv
for units in 3 4; do
    dir=$out/u$units
    rm -rf "$out/target" "$dir"
    mkdir "$dir"
    RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -C codegen-units=$units --remap-path-prefix=$p=/src" \
        CARGO_TARGET_DIR=$out/target cargo +1.95.0 build --release --locked --manifest-path "$p/harness/Cargo.toml"
    cp "$out"/target/release/deps/hl_p06_bin-*.rcgu.o "$dir/"
done
rm -rf "$out/target"
