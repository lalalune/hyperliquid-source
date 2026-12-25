#!/bin/bash
set -euo pipefail
out=${1:?fresh directory under work}
mkdir "$out"
rustc +1.95.0 --version
cargo +1.95.0 --version
orig=research/work-items/RE-010-alt-action-deserializers/harness
vendor=$PWD/src/global-constants/vendor/serde_json-1.0.152
location=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json
cp -r "$orig" "$out/harness"
sed -i -e "s|../../../../../src/|$PWD/src/|g" -e "s|../../../../src/|$PWD/src/|g" \
 -e "s|../../RE-012-node115-tuple-line-writers/|$PWD/research/work-items/RE-012-node115-tuple-line-writers/|g" \
 -e 's|src/node-runtime/vendor/serde_json-1.0.154|src/global-constants/vendor/serde_json-1.0.152|g;s/1\.0\.154/1.0.152/g' \
 "$out"/harness/{Cargo.lock,Cargo.toml,readers/Cargo.toml}
deps=$out/deps
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 RUSTFLAGS="-Csave-temps --remap-path-prefix=$vendor=$location" \
 cargo +1.95.0 build --jobs 5 --locked --offline --release --target x86_64-unknown-linux-gnu \
 --manifest-path "$out/harness/Cargo.toml" --target-dir "$deps" --bin alt-action-harness
