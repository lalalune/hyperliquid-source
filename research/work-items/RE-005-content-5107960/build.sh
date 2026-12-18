#!/bin/bash
set -euo pipefail
# The relative paths in the locked harness require an output under work/.
out=work/content71
test ! -e "$out/tree"
mkdir -p "$out/tree"
t=$out/tree
cp -r research/work-items/RE-010-alt-action-serializers/harness "$t/harness"
cp -r src/node115-alt-trading-action-serialize "$t/action"
cp -r src/node-runtime/vendor/serde_json-1.0.154 "$t/json"
sed -i -e 's|../../../../src/node115-alt-trading-action-serialize|../action|' \
    -e 's|../../../../src/node-runtime/vendor/serde_json-1.0.154|../json|' \
    -e 's|../../RE-012-node115|../../../../research/work-items/RE-012-node115|' "$t/harness/Cargo.toml"
sed -i 's|path = "../|path = "../../../../src/|g' "$t/action/Cargo.toml"
sed -i 's/node115_alt_trading_action_serialize::to_json(a)/serde_json::to_vec(a)/' "$t/harness/src/main.rs"
sed -i -e 's/X_(Vec<Index>)/X_(UnvalidatedCollection<Vec<Index>>)/' \
    -e 's/L_(BTreeSet<u32>)/L_(UnvalidatedCollection<BTreeSet<u32>>)/' "$t/action/src/vote_global.rs"
patch --fuzz=0 -s -d "$t/action" -p2 <research/work-items/RE-005-map-collectors-50548f0/project.patch
sed -i '165i\#[cfg(test)]' "$t/action/src/lib.rs"
sed -i '1804i\    #[inline(never)]' "$t/json/src/ser.rs"
cp -r src/node-runtime/vendor/zmij-1.0.23 "$t/zmij"
sed -i 's|../../../../src/node-runtime/vendor/zmij-1.0.23|../zmij|' "$t/harness/Cargo.toml"
sed -i '/^        unsafe fn write_to_zmij_buffer/i\        #[inline(never)]' "$t/zmij/src/lib.rs"
sed -i '320s/inline/inline(never)/;589s/inline/inline(never)/' "$t/json/src/ser.rs"
sed -i '/^pub fn main() {/a\    black_box(<serde_json::ser::CompactFormatter as serde_json::ser::Formatter>::write_byte_array::<\&mut Vec<u8>>);' "$t/harness/src/main.rs"
sed -i '/^pub fn main() {/a\    black_box(<serde_json::ser::PrettyFormatter as serde_json::ser::Formatter>::write_byte_array::<\&mut Vec<u8>> as *const ());' "$t/harness/src/main.rs"
cp "$t/json/src/ser.rs" "$out/base.rs"
python3 -B "$(dirname "$0")/tuple.py" "$t/json/src/ser.rs"
export CARGO_BUILD_JOBS=5 RUSTFLAGS='-C save-temps'
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=13
build() {
    cargo +1.95.0 rustc --release --offline --locked --target x86_64-unknown-linux-gnu \
        --manifest-path "$t/harness/Cargo.toml" --bin alt-action-harness -- -Ccodegen-units=3
}
for run in pcheck prepeat pcontrol; do
    export CARGO_TARGET_DIR="$PWD/$out/$run/build"
    test ! -e "$CARGO_TARGET_DIR"
    if [ "$run" = pcontrol ]; then
        cp "$out/base.rs" "$t/json/src/ser.rs"
    fi
    build
done
