#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
prior=research/work-items/RE-008-i3926-global-vote-53b2db0
base=${1:?new directory directly under work/}
test "$(realpath "$(dirname "$base")")" = "$PWD/work"
test ! -e "$base"
mkdir -p "$base/stage"
h="$base/stage/harness"
m="$base/stage/model"
cp -R research/work-items/RE-010-alt-action-serializers/harness "$h"
cp -R src/node115-alt-trading-action-serialize "$m"
cp "$p/main.rs" "$h/src/main.rs"
sed -i 's|../../RE-012-|../../../../research/work-items/RE-012-|g;s|../../../../src/node115-alt-trading-action-serialize|../model|' "$h/Cargo.toml"
sed -i 's|"../node115-|"../../../../src/node115-|g' "$m/Cargo.toml"
(cd "$m" && patch -p1) < "$prior/types.patch"
if [[ ${2:-} != control ]]; then
    sed -i 's/cfg_attr(feature = "inline-maps", inline)/cfg_attr(feature = "inline-maps", inline(always))/' "$m/src/types.rs"

    sed -i "s/^    Q(Option<u64>),$/    Q(Option<crate::types::Units>),/" "$m/src/vote_global.rs"
fi
sha256sum "$m/src/types.rs" "$m/src/vote_global.rs" "$h/Cargo.lock" "$h/src/main.rs"
CARGO_HOME="$base/home" CARGO_TARGET_DIR="$base/out" RUSTFLAGS=-Csave-temps \
    cargo +1.95.0 build -j5 --bin alt-action-harness --offline --release --locked \
    --features inline-maps --target x86_64-unknown-linux-gnu --manifest-path "$h/Cargo.toml"
