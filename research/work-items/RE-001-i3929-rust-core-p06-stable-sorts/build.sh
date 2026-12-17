#!/usr/bin/env bash
# Builds the probes with several codegen-unit counts and collects the objects written after ThinLTO.
set -euo pipefail
p=$(realpath "$(dirname "$0")")
out=$(realpath -m "${1:?output directory}")
mkdir -p "$out"
rustc +1.95.0 -Vv
for units in 1 2 3 4 5 6 8; do
    for companion in none few many; do
        dir=$out/u$units-$companion
        rm -rf "$out/target" "$dir"
        mkdir "$dir"
        RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -C codegen-units=$units --cfg companion=\"$companion\" --remap-path-prefix=$p=/src" \
            CARGO_TARGET_DIR=$out/target cargo +1.95.0 build --release --locked --manifest-path "$p/harness/Cargo.toml"
        cp "$out"/target/release/deps/sort_bin-*.rcgu.o "$dir/"
    done
done
rm -rf "$out/target"
