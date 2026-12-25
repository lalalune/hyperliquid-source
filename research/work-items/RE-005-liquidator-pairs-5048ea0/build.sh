#!/usr/bin/env bash
set -euo pipefail
out=$1
[[ $out =~ ^work/[A-Za-z0-9_-]+$ && ! -e $out ]]
mkdir "$out"
cp -R research/work-items/RE-010-alt-action-serializers/harness "$out/"
cp -R src/node-runtime/vendor/serde_json-1.0.154 "$out/json"
t="$out/harness"
sed -i -e 's|../../../../src|../../../src|g' -e 's|../../RE-012|../../../research/work-items/RE-012|g' \
    -e 's|../../../src/node-runtime/vendor/serde_json-1.0.154|../json|' "$t/Cargo.toml"
cp "$(dirname "$0")/probe.rs" "$t/src/main.rs"
if [[ ${2:-} == control ]]; then
    sed -i '/black_box(.*collect_seq/d' "$t/src/main.rs"
fi
export CARGO_TARGET_DIR="$PWD/$out" RUSTFLAGS='-C save-temps --cap-lints=allow' CARGO_BUILD_JOBS=5
cargo +1.95.0 rustc --release --offline --locked --target x86_64-unknown-linux-gnu \
    --manifest-path "$t/Cargo.toml" --bin alt-action-harness --features inline-maps -- -Ccodegen-units=7
