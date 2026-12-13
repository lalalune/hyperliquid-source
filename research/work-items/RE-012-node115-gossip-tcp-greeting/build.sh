#!/bin/bash
# Run from the root. Build the real transport crate in two release directories.
set -euo pipefail
packet=$(dirname "$0")
d=${1:-work/runtime-gossip-115}
for j in 5 6; do
    CARGO_PROFILE_RELEASE_PANIC=abort CARGO_PROFILE_RELEASE_LTO=thin \
        CARGO_TARGET_DIR="$PWD/$d/bitcode$j" cargo +1.95.0 build -j3 --offline \
        --locked --release --manifest-path src/net-utils/Cargo.toml
    dir="$d/bitcode$j/release"
    mkdir -p "$d/thin$j"
    rustc +1.95.0 --edition=2021 --crate-type=cdylib -C opt-level=3 -C overflow-checks=yes \
        -C panic=abort -C lto=thin -C save-temps --emit=obj,link \
        --extern net_utils="$dir/libnet_utils.rlib" -L dependency="$dir/deps" \
        "$packet/greeting_thin.rs" --out-dir "$d/thin$j"
    sha256sum "$d"/thin"$j"/greeting_thin.greeting_thin.*o
done
