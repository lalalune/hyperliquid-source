#!/usr/bin/env bash
# RE-005 #3912. build.sh OUT DEPS [rustc arguments for the driver]: one offline ThinLTO build, run from the repository root.
# DEPS is the target directory of the locked RE-010 harness with the repository's serde_json 1.0.152 (made here when absent).
set -euo pipefail
out=${1:?new object directory under work}
deps=${2:?dependency directory under work}
p=$(dirname "$0")
test ! -e "$out"
packets=$PWD/research/work-items
if [[ ! -d $deps ]]; then
    mkdir -p "$deps"
    cp -r "$packets/RE-010-alt-action-deserializers/harness" "$deps/harness"
    # As in RE-005-i3912-json-action-readers: absolute paths, and the release whose read.rs line is the node's.
    sed -i -e "s|../../../../../src/|$PWD/src/|g" -e "s|../../../../src/|$PWD/src/|g" \
        -e "s|../../RE-012-node115-tuple-line-writers/|$packets/RE-012-node115-tuple-line-writers/|g" \
        -e 's|src/node-runtime/vendor/serde_json-1.0.154|src/global-constants/vendor/serde_json-1.0.152|g;s/1\.0\.154/1.0.152/g' \
        "$deps"/harness/{Cargo.lock,Cargo.toml,readers/Cargo.toml}
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 RUSTFLAGS="-C save-temps" cargo +1.95.0 build --jobs 4 --target-dir "$deps" \
        --target x86_64-unknown-linux-gnu --offline --locked --release --manifest-path "$deps/harness/Cargo.toml" --bin alt-action-harness
fi
mkdir "$out"
d=$deps/x86_64-unknown-linux-gnu/release/deps
cfg=(--edition=2021 --target x86_64-unknown-linux-gnu -Ldependency="$d" -Ldependency="$deps/release/deps" -Copt-level=3
     -Cembed-bitcode=yes -Coverflow-checks=on -Awarnings --out-dir "$out")
add() {
    local lib f
    for lib in "$@"; do
        f=("$d"/lib"$lib"-*.rlib)
        test "${#f[@]}" = 1
        cfg+=(--extern "$lib=${f[0]}")
    done
}
add serde const_hex alt_u256 bytes chrono
crate=node115_alt_trading_action_deserialize
rustc +1.95.0 "${cfg[@]}" -Ccodegen-units=16 --crate-name "$crate" --crate-type rlib src/node115-alt-trading-action-deserialize/src/lib.rs
add serde_json rmp_serde tikv_jemallocator
# The objects are complete before the link, which is not needed.
rustc +1.95.0 "${cfg[@]}" -Ccodegen-units=4 --crate-name delayed_action --extern "$crate=$out/lib$crate.rlib" -Clto=thin -Csave-temps \
    -Clinker=true -Cllvm-args=-threads=3 "${@:3}" "$p/driver.rs"
find "$out" -name '*.bc' -delete
