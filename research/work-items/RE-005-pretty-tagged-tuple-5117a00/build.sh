#!/usr/bin/env bash
set -euo pipefail
out=${1:?new directory under work}
[[ $out =~ ^work/[a-zA-Z0-9_-]+$ && ! -e $out ]]
here=$(dirname "$0")
mkdir "$out"
cp -R research/work-items/RE-010-alt-action-serializers/harness "$out/"
cp -R src/node-runtime/vendor/serde_json-1.0.154 "$out/json"
cp -R src/node-runtime/vendor/serde-1.0.229 "$out/serde"
cp -R src/node-runtime/vendor/serde_core-1.0.229 "$out/core"
sed -i -e 's|../../../../src/|../../../src/|g' -e 's|../../RE-012-|../../../research/work-items/RE-012-|' \
    -e 's|../../../src/node-runtime/vendor/serde-1.0.229|../serde|' \
    -e 's|../../../src/node-runtime/vendor/serde_json-1.0.154|../json|' \
    -e 's|../../../src/node-runtime/vendor/serde_core-1.0.229|../core|' "$out/harness/Cargo.toml"
# Reuse the Vec specialization of the pretty writer, leaving the Action source alone.
sed -n '/^--- core\/src\/ser\/impls.rs/,$p' "$here/../RE-005-pretty-operation-50c35b0/fields.patch" |
    patch --fuzz=0 -s -d "$out" -p0
sed -i '619s/inline/inline(never)/' "$out/json/src/ser.rs"
cp "$here/probe.rs" "$out/harness/src/bin/indented.rs"
if [[ ${2:-} == byte-only ]]; then
    sed -i '/black_box(words/d; /^fn words/d' "$out/harness/src/bin/indented.rs"
elif [[ ${2:-} == compact ]]; then
    sed -i "s/to_vec_pretty/to_vec/" "$out/harness/src/bin/indented.rs"
fi
export CARGO_TARGET_DIR="$PWD/$out" RUSTFLAGS='-C save-temps' CARGO_PROFILE_RELEASE_CODEGEN_UNITS=13 CARGO_BUILD_JOBS=5
cargo +1.95.0 rustc --release --offline --locked --target x86_64-unknown-linux-gnu \
    --manifest-path "$out/harness/Cargo.toml" --bin indented -- -Ccodegen-units=4
