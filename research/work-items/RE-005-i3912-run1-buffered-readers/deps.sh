#!/bin/bash
# Rustc-only builds below consume the existing locked, vendored dependencies.
set -euo pipefail
out=${1:?new directory under work}
test ! -e "$out"
mkdir "$out"
rustc +1.95.0 -Vv
cargo +1.95.0 -V
orig=research/work-items/RE-010-alt-action-deserializers/harness
cp -r "$orig" "$out/harness"
sed -i -e "s|../../../../../src/|$PWD/src/|g" -e "s|../../../../src/|$PWD/src/|g" \
 -e "s|../../RE-012-node115-tuple-line-writers/|$PWD/research/work-items/RE-012-node115-tuple-line-writers/|g" \
 -e 's|src/node-runtime/vendor/serde_json-1.0.154|src/global-constants/vendor/serde_json-1.0.152|g;s/1\.0\.154/1.0.152/g' \
 "$out"/harness/{Cargo.lock,Cargo.toml,readers/Cargo.toml}
sha256sum "$orig"/Cargo.lock "$out/harness/Cargo.lock"
location=/home/ubuntu/hl/code_Mainnet/z_vendor
vendor=$PWD/src/node-runtime/vendor
flags="-Csave-temps -Cllvm-args=-threads=1"
flags+=" --remap-path-prefix=$PWD/src/global-constants/vendor/serde_json-1.0.152=$location/serde_json"
flags+=" --remap-path-prefix=$vendor/serde-1.0.229=$location/serde"
flags+=" --remap-path-prefix=$vendor/serde_core-1.0.229=$location/serde_core"
flags+=" --remap-path-prefix=$vendor/rmp-serde-1.3.0=$location/rmp-serde"
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 RUSTFLAGS="$flags" \
 cargo +1.95.0 build --jobs 1 --locked --offline --release --target x86_64-unknown-linux-gnu \
 --manifest-path "$out/harness/Cargo.toml" --target-dir "$out/deps" --bin alt-action-harness
