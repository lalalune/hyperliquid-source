#!/usr/bin/env bash
set -euo pipefail
out=${1:?fresh work folder}
[[ $out =~ ^work/[a-zA-Z0-9_-]+$ && ! -e $out ]]
here=$(dirname "$0")
mkdir "$out"
cp -R research/work-items/RE-010-i3912-action-serializers-rmp0814/harness "$out/"
cp -R src/node-runtime/vendor/serde_json-1.0.154 "$out/json"
cp -R src/node-runtime/vendor/serde_core-1.0.229 "$out/core"
cp -R src/node115-alt-trading-action-serialize "$out/action"
sed -i 's|path = "../|path = "../../../src/|g' "$out/action/Cargo.toml"
sed -i -e 's|../../../../src/|../../../src/|g' -e 's|../../RE-012-|../../../research/work-items/RE-012-|' \
    -e 's|../../../src/node115-alt-trading-action-serialize|../action|' \
    -e 's|../../../src/node-runtime/vendor/serde_json-1.0.154|../json|' \
    -e 's|../../../src/node-runtime/vendor/serde_core-1.0.229|../core|' "$out/harness/Cargo.toml"
patch --fuzz=0 -s -d "$out" -p0 <"$here/../RE-005-pretty-operation-50c35b0/fields.patch"
patch --fuzz=0 -s -d "$out" -p0 <"$here/vote.patch"
cp "$here/probe.rs" "$out/harness/src/bin/indented.rs"
if [[ ${2:-} == control ]]; then
    # Format the token through the ordinary value serializer.
    sed -i 's/ | "token")/)/' "$out/json/src/ser.rs"
    ! grep -Fq '| "token")' "$out/json/src/ser.rs"
fi
export CARGO_TARGET_DIR="$PWD/$out" RUSTFLAGS='-C save-temps' CARGO_PROFILE_RELEASE_CODEGEN_UNITS=13 CARGO_BUILD_JOBS=5
cargo +1.95.0 rustc --release --offline --locked --target x86_64-unknown-linux-gnu \
    --manifest-path "$out/harness/Cargo.toml" --bin indented -- -Ccodegen-units=6
