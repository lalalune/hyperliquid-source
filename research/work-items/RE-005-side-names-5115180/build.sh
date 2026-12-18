#!/usr/bin/env bash
set -euo pipefail
out=${1:?fresh work directory}
[[ $out =~ ^work/[a-zA-Z0-9_-]+$ && ! -e $out ]]
mkdir "$out"
cp -R research/work-items/RE-010-i3912-action-serializers-rmp0814/harness "$out/"
cp -R src/node-runtime/vendor/serde_json-1.0.154 "$out/json"
cp -R src/node-runtime/vendor/serde_core-1.0.229 "$out/core"
sed -i -e 's|../../../../src/|../../../src/|g' -e 's|../../RE-012-|../../../research/work-items/RE-012-|' \
    -e 's|../../../src/node-runtime/vendor/serde_json-1.0.154|../json|' \
    -e 's|../../../src/node-runtime/vendor/serde_core-1.0.229|../core|' "$out/harness/Cargo.toml"
sed -i '1855i\    #[inline(always)]' "$out/core/src/ser/mod.rs"
sed -i -e '514s/inline/inline(always)/' -e '545s/inline/inline(always)/' \
    -e '619s/inline/inline(never)/' -e '645s/inline/inline(always)/' \
    -e '691s/inline/inline(always)/' "$out/json/src/ser.rs"
f="$out/harness/src/bin/indented.rs"
cat "$(dirname "$0")/side.rs" >>"$f"
sed -i '/^fn main() {/a\    black_box(side_names as fn(\&mut _, \&_) -> _);' "$f"
export CARGO_TARGET_DIR="$PWD/$out" RUSTFLAGS='-C save-temps' CARGO_PROFILE_RELEASE_CODEGEN_UNITS=13 CARGO_BUILD_JOBS=5
cargo +1.95.0 rustc --release --offline --locked --target x86_64-unknown-linux-gnu \
    --manifest-path "$out/harness/Cargo.toml" --bin indented -- -Ccodegen-units=4
