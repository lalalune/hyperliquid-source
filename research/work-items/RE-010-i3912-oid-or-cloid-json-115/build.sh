#!/bin/bash
set -euo pipefail
w=$1
test ! -e "$w"
mkdir -p "$w"
d=research/work-items/RE-010-alt-action-deserializers/harness
export CARGO_HOME="$PWD/$w/empty" CARGO_BUILD_JOBS=2 RUSTFLAGS='-C save-temps' CARGO_PROFILE_RELEASE_CODEGEN_UNITS=5 CARGO_TARGET_DIR="$PWD/$w/deps"
export RUSTC="$(rustup which --toolchain 1.95.0 rustc)"
cargo +1.95.0 rustc --release --offline --locked --target x86_64-unknown-linux-gnu \
    --manifest-path "$d/Cargo.toml" --bin alt-action-harness \
    --config 'target.x86_64-unknown-linux-gnu.jemalloc.rustc-link-lib=["c"]' \
    --config 'target.x86_64-unknown-linux-gnu.jemalloc.rustc-cfg=["prefixed"]' \
    -- -Clinker=true
base=$CARGO_TARGET_DIR
d=$base/x86_64-unknown-linux-gnu/release/deps
p=$(dirname "$0")
original=research/work-items/RE-008-i3912-oid-or-cloid-rmp-421af50-115/probe/src
sed '/^#\[serde(untagged)\]/,$d' "$original/lib.rs" | sed '$d' >"$w/model.rs"
cat "$p/reader.rs" >>"$w/model.rs"
sed -n '/^#\[derive(Deserialize)\] pub struct Modify/,$p' "$original/lib.rs" >>"$w/model.rs"
flags=(--target x86_64-unknown-linux-gnu --edition 2021 -Copt-level=3 -Coverflow-checks=on
       "-Ldependency=$d" "-Ldependency=$base/release/deps" -Clinker=true -Ccodegen-units=16 -Csave-temps)
for lib in serde rmp_serde serde_json; do
    files=("$d/lib$lib-"*.rlib)
    test "${#files[@]}" = 1
    flags+=(--extern "$lib=${files[0]}")
done
build() {
    local out="$w/$1" source=$2
    shift 2
    mkdir "$out"
    "$RUSTC" "${flags[@]}" --crate-type=rlib --crate-name oid_probe --out-dir "$out" \
        -Clinker-plugin-lto --emit=link,llvm-ir "$@" "$source"
    "$RUSTC" "${flags[@]}" -Clto=thin --crate-name oid_probe_bin --extern "oid_probe=$out/liboid_probe.rlib" \
        --out-dir "$out" "$@" "$original/main.rs"
}
# Limit the nondefault compiler setting to these local probe builds.
build derive "$original/lib.rs"
RUSTC_BOOTSTRAP=1 build mapped "$original/lib.rs" -Zinline-mir=no
RUSTC_BOOTSTRAP=1 build projected "$w/model.rs" -Zinline-mir=no
