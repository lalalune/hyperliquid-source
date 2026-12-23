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
if [ "${2:-}" != control ]; then
    cat >> "$t/serde/src/private/ser.rs" <<'RS'
#[inline(never)]
pub fn append_content(values: &mut Vec<Content>, value: Content) {
    values.push(value)
}
RS
fi
# Keep allocation sizes variable in the shared RawVec helper.
if [ "$2" != specialized ] && [ "$2" != control ]; then
    cat >> "$t/serde/src/private/ser.rs" <<'RS'
#[inline(never)]
pub fn append_widths(a:&mut Vec<u8>, b:&mut Vec<u32>, c:&mut Vec<u128>, d:&mut Vec<String>, n:usize) {
    a.reserve(n);
    b.reserve(n);
    c.reserve(n);
    d.reserve(n);
    a.push(0);
    b.push(0);
    c.push(0);
    d.push(String::new());
}
RS
    sed -i '/^fn main() {/a\    black_box(serde::__private229::ser::append_widths as fn(_,_,_,_,_));' "$t/harness/src/main.rs"
fi
export CARGO_TARGET_DIR="$PWD/$out/build" RUSTFLAGS='-C save-temps --cap-lints=allow'
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=13
cargo +1.95.0 rustc --release --offline --locked --target x86_64-unknown-linux-gnu \
  --manifest-path "$t/harness/Cargo.toml" --bin alt-action-harness -- -Ccodegen-units=7
