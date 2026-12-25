#!/bin/bash
set -eu
out=${1:?fresh directory under work/}
mkdir "$out"
export CARGO_HOME="$PWD/$out/home" CARGO_TARGET_DIR="$PWD/$out/target"
for mode in direct wider; do
    args=()
    if [ "$mode" = wider ]; then args=(--features wider); fi
    cargo +1.95.0 rustc --manifest-path "$(dirname "$0")/model/Cargo.toml" \
        --release --bin cache-pair --offline --locked -j4 "${args[@]}" -- -Clink-arg=-Wl,--emit-relocs
    cp "$out/target/release/cache-pair" "$out/$mode"
done
