#!/bin/bash
set -euo pipefail
out=work/$1
test ! -e "$out"
mkdir -p "$out/tree"
t=$out/tree
cp -r research/work-items/RE-010-alt-action-serializers/harness "$t/harness"
cp -r src/node-runtime/vendor/serde-1.0.229 "$t/serde"
sed -i -e 's|../../../../src/node-runtime/vendor/serde-1.0.229|../serde|' \
       -e 's|../../RE-012-node115|../../../../research/work-items/RE-012-node115|' "$t/harness/Cargo.toml"
sed -i '409i\        #[inline(never)]' "$t/serde/src/private/ser.rs"
# Keep grow_one in serde's compilation unit and expose the buffered field method.
sed -i 's/^mod content {/pub mod content {/' "$t/serde/src/private/ser.rs"
cat >> "$t/serde/src/private/ser.rs" <<'RS'
#[inline(never)]
pub fn append_field(fields: &mut Vec<(&'static str, Content)>, key: &'static str, value: Content) {
    fields.push((key, value))
}
RS
cp "$(dirname "$0")/main.rs" "$t/harness/src/main.rs"
if [ "${2:-}" = control ]; then
    sed -i "s/bytes::Cloid as Fixed/bytes::H160 as Fixed/" "$t/harness/src/main.rs"
    sed -i 's/type Duration = Unvalidated<DurationString>/type Duration = Unvalidated<DecimalString>/' "$t/harness/src/main.rs"
fi
export CARGO_TARGET_DIR="$PWD/$out/build" RUSTFLAGS='-C save-temps --cap-lints=allow'
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=13
cargo +1.95.0 rustc --release --offline --locked --target x86_64-unknown-linux-gnu \
  --manifest-path "$t/harness/Cargo.toml" --bin alt-action-harness -- -Ccodegen-units=1
