#!/bin/bash
set -eu
out=work/$1
test ! -e "$out"
mkdir -p "$out/tree"
cp -R research/work-items/RE-008-alt-global-votes/harness "$out/tree/"
f="$out/tree/harness/l/src/votes.rs"
if [ "${2:-}" != control ]; then
    sed -i 's/CancelUserOrders(User, Option<Un<u32>>)/CancelUserOrders(User, Option<AssetWire>)/' "$f"
    grep -qF 'CancelUserOrders(User, Option<AssetWire>)' "$f"
fi
export CARGO_BUILD_JOBS=5
export CARGO_TARGET_DIR="$PWD/$out/build" RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
cargo +1.95.0 build --manifest-path "$out/tree/harness/Cargo.toml" --release --offline --locked
