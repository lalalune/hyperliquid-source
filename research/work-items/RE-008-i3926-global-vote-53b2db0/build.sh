#!/bin/bash
set -eu
d=$(dirname "$0")
base=$1
test ! -e "$base"
mkdir -p "$base/stage"
h="$base/stage/harness"
m="$base/stage/model"
cp -R research/work-items/RE-010-alt-action-serializers/harness "$h"
cp -R src/node115-alt-trading-action-serialize "$m"
cp "$d/main.rs" "$h/src/main.rs"
sed -i 's|../../RE-012-|../../../../research/work-items/RE-012-|g;s|../../../../src/node115-alt-trading-action-serialize|../model|' "$h/Cargo.toml"
sed -i 's|"../node115-|"../../../../src/node115-|g' "$m/Cargo.toml"
if test "${2:-}" != control; then
    (cd "$m" && patch -p1) < "$d/types.patch"
fi
sha256sum "$m/src/vote_global.rs" "$m/src/validator.rs" "$h/Cargo.lock" "$h/src/main.rs"
CARGO_HOME="$base/home" CARGO_TARGET_DIR="$base/out" RUSTFLAGS=-Csave-temps \
  cargo +1.95.0 build -j5 --bin alt-action-harness --offline --release --locked \
  --target x86_64-unknown-linux-gnu --manifest-path "$h/Cargo.toml"
