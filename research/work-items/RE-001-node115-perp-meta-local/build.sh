#!/usr/bin/env bash
set -euo pipefail
[[ $1 =~ ^[a-zA-Z0-9_-]+$ ]]
p=work/$1/input/harness
mkdir -p "$p"
cp -R research/work-items/RE-004-node115-perp-asset-writers/harness/. "$p/"
sed -i 's|../../RE-001-node115-alt-indexmap|../../../../research/work-items/RE-001-node115-alt-indexmap|' "$p/Cargo.toml"
sed -i 's/base_l1map::L1Map/L1Map/g' "$p/l/src/lib.rs"
sed -n '5,$p' "$p/m/src/lib.rs" >> "$p/l/src/lib.rs"
sed -i "s/s.collect_map(self.iter())/s.collect_seq(self.iter())/" "$p/l/src/lib.rs"
cat "$(dirname "$0")/tests.rs" >> "$p/l/src/lib.rs"
export RUSTFLAGS='-C save-temps -C symbol-mangling-version=v0' CARGO_BUILD_JOBS=3 CARGO_TARGET_DIR=work/$1/target
cargo +1.95.0 build --release --offline --locked --manifest-path "$p/Cargo.toml"
cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml" -p perp_asset --lib
