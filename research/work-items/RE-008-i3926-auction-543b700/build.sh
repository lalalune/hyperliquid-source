#!/bin/bash
set -eu
base=$1
test ! -e "$base"
d=$(dirname "$0")
parent=research/work-items/RE-008-i3926-global-vote-53b2db0
mkdir -p "$base/stage"
h="$base/stage/harness"
m="$base/stage/model"
cp -R research/work-items/RE-010-i3912-direct-action-serializers/harness "$h"
cp -R src/node115-alt-trading-action-serialize "$m"
cp "$d/main.rs" "$h/src/main.rs"
sed -i 's|../../RE-012-|../../../../research/work-items/RE-012-|g;s|../../../../src/node115-alt-trading-action-serialize|../model|' "$h/Cargo.toml"
sed -i 's|"../node115-|"../../../../src/node115-|g' "$m/Cargo.toml"
(cd "$m" && patch -p1) < "$parent/types.patch"
(cd "$m" && patch -p1) < "$d/auction.patch"
if test "${2:-}" = control; then
    sed -i '/^pub enum GasAuctionChange {/,/^}/ {s/^    D,$/    D(GasAuctionParams),/;s/^    E(GasAuctionParams),$/    E,/;}' "$m/src/vote_global.rs"
fi
sha256sum "$m/src/vote_global.rs" "$m/src/validator.rs" "$h/Cargo.lock" "$h/src/main.rs"
CARGO_HOME="$base/home" CARGO_TARGET_DIR="$base/out" RUSTFLAGS=-Csave-temps \
  cargo +1.95.0 build -j5 --bin wave5-direct-ser --offline --release --locked \
  --target x86_64-unknown-linux-gnu --manifest-path "$h/Cargo.toml"
