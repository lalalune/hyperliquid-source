#!/usr/bin/env bash
set -euo pipefail
[[ $1 =~ ^[a-zA-Z0-9_-]+$ ]]
p=work/$1/input/crate
mkdir -p "$p"
cp -R research/work-items/RE-001-node115-l1map-serialize-s208/crate/. "$p/"
sed -i 's/s.collect_map(/s.collect_seq(/;s/(a map of pairs)/(a sequence of pairs)/' "$p/l/src/lib.rs"
cat "$(dirname "$0")/tests.rs" >> "$p/b/src/main.rs"
export CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="work/$1/target"
RUSTFLAGS='-C save-temps' CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 cargo +1.95.0 build --offline --locked --release --manifest-path "$p/Cargo.toml"
cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml" -p l1map_ser_bin
