#!/bin/bash
set -euo pipefail
# The relative paths in the locked harness require an output under work/.
stage() {
    out=work/$1
    test ! -e "$out"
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
    patch --fuzz=0 -s -d "$t/action" -p0 <"$(dirname "$0")/$2.patch"
    export CARGO_BUILD_JOBS=5 CARGO_TARGET_DIR="$PWD/$out/build" RUSTFLAGS='-C save-temps'
    export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=13
    build
}
build() {
    cargo +1.95.0 rustc --release --offline --locked --target x86_64-unknown-linux-gnu \
        --manifest-path "$t/harness/Cargo.toml" --bin alt-action-harness -- -Ccodegen-units=3
}
stage mov71types types
# Keep the input path unchanged in the second build.
export CARGO_TARGET_DIR="$PWD/work/mov71repeat/build"
test ! -e "$CARGO_TARGET_DIR"
build
stage mov71lib lib
