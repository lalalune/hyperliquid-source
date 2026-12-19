#!/bin/bash
set -euo pipefail
out=work/$1
test ! -e "$out"
mkdir -p "$out/tree"
t=$out/tree
cp -r research/work-items/RE-010-alt-action-serializers/harness "$t/harness"
cp -r src/node-runtime/vendor/serde-1.0.229 "$t/serde"
cp -r src/node-runtime/vendor/serde_core-1.0.229 "$t/core"
sed -i -e 's|../../../../src/node-runtime/vendor/serde-1.0.229|../serde|' \
       -e 's|../../../../src/node-runtime/vendor/serde_core-1.0.229|../core|' \
       -e 's|../../RE-012-node115|../../../../research/work-items/RE-012-node115|' "$t/harness/Cargo.toml"
sed -i '103s/inline/inline(never)/' "$t/core/src/ser/impls.rs"
sed -i '368i\        #[inline(never)]' "$t/serde/src/private/ser.rs"
cat >> "$t/serde/src/private/ser.rs" <<'RS'
#[inline(never)]
pub fn append_tuple(fields: &mut Vec<Content>, value: Content) {
    fields.push(value)
}
RS
cp "$(dirname "$0")/main.rs" "$t/harness/src/main.rs"
if [ "${2:-}" = control ]; then
    sed -i 's/Option<AssetWire>/Option<node115_alt_trading_action_serialize::unvalidated::Unvalidated<u32>>/' "$t/harness/src/main.rs"
fi
export CARGO_BUILD_JOBS=5
export CARGO_TARGET_DIR="$PWD/$out/build" RUSTFLAGS='-C save-temps --cap-lints=allow'
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=13
cargo +1.95.0 rustc --release --offline --locked --target x86_64-unknown-linux-gnu \
  --manifest-path "$t/harness/Cargo.toml" --bin alt-action-harness -- -Ccodegen-units=2
