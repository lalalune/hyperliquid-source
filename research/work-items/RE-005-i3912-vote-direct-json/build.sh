#!/usr/bin/env bash
set -euo pipefail
out=${1:?fresh work/subdir}
[[ "$out" =~ ^work/[a-zA-Z0-9_-]+$ ]]
mkdir "$out"
cp -R research/work-items/RE-010-alt-action-serializers/harness "$out/"
# Keep the same path topology as RE-005-vote-cleanup-50cd9b0.
cp -R src/node-runtime/vendor/serde-1.0.229 "$out/serde"
sed -i '662i\        #[inline(always)]' "$out/serde/src/private/ser.rs"
cp -R src/node115-alt-trading-action-serialize "$out/action"
packet=$(dirname "$0")
patch -p1 --fuzz=0 -s -d "$out" < "$packet/../RE-005-i3912-vote-gas-tuple/model.patch"
patch -p1 --fuzz=0 -s -d "$out" < "$packet/direct.patch"
sed -i '/^inline-maps = /a l1-vote-text = []' "$out/action/Cargo.toml"
sed -i '/^separate-unit = /a l1-vote-text = ["node115-alt-trading-action-serialize/l1-vote-text"]' "$out/harness/Cargo.toml"
sed -i 's|path = "../|path = "../../../src/|g' "$out/action/Cargo.toml"
sed -i -e 's|../../../../src/|../../../src/|g' -e 's|../../RE-012-|../../../research/work-items/RE-012-|' \
    -e 's|../../../src/node-runtime/vendor/serde-1.0.229|../serde|' \
    -e 's|../../../src/node115-alt-trading-action-serialize|../action|' "$out/harness/Cargo.toml"
cp -R src/node115-db/vendor/rmp-0.8.14 "$out/rmp"
cp -R src/node-runtime/vendor/rmp-serde-1.3.0 "$out/rmps"
cp research/work-items/RE-010-i3912-action-serializers-rmp0814/harness/Cargo.lock "$out/harness/"
sed -i '/^pub fn write_map_len</i#[inline]' "$out/rmp/src/encode/mod.rs"
sed -i '18s/{encode, Marker}/encode/
182s/inline/inline(always)/
184s/Result<Marker/Result<()/
735s/inline/inline(always)/
701s/len))/len).map(drop))/
737s/len))/len).map(drop))/' "$out/rmps/src/encode.rs"
sed -i '/^\[patch.crates-io\]/a paste = { path = "../../../src/node115-l1-block-number-precompile/vendor/paste-1.0.15" }
s|../../../src/node-runtime/vendor/rmp-0.8.15|../rmp|
s|../../../src/node-runtime/vendor/rmp-serde-1.3.0|../rmps|' "$out/harness/Cargo.toml"
export CARGO_TARGET_DIR="$PWD/$out" RUSTFLAGS='-C save-temps' CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4 CARGO_BUILD_JOBS=1
cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu --manifest-path "$out/harness/Cargo.toml" --features separate-unit,l1-vote-text --bin shared
