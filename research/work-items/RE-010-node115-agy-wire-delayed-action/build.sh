#!/usr/bin/env bash
# Offline ThinLTO build for RE-010-node115-agy-wire-delayed-action.
# Usage: build.sh OUT_DIR [DEPS_DIR]
set -euo pipefail
out=${1:?output directory under work/}
deps=${2:-work/agy-deps}
p=$(realpath "$(dirname "$0")")
packets=$PWD/research/work-items

if [[ ! -d "$deps/x86_64-unknown-linux-gnu/release/deps" ]]; then
    mkdir -p "$deps"
    cp -r "$packets/RE-010-alt-action-deserializers/harness" "$deps/harness"
    sed -i -e "s|../../../../../src/|$PWD/src/|g" -e "s|../../../../src/|$PWD/src/|g" \
        -e "s|../../RE-012-node115-tuple-line-writers/|$packets/RE-012-node115-tuple-line-writers/|g" \
        -e "s|src/node-runtime/vendor/serde_json-1.0.154|src/global-constants/vendor/serde_json-1.0.152|g;s/1\.0\.154/1.0.152/g" \
        "$deps"/harness/{Cargo.lock,Cargo.toml,readers/Cargo.toml}
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 RUSTFLAGS="-C save-temps" cargo +1.95.0 build --jobs 4 --target-dir "$deps" \
        --target x86_64-unknown-linux-gnu --offline --locked --release --manifest-path "$deps/harness/Cargo.toml" --bin alt-action-harness
fi

d="$deps/x86_64-unknown-linux-gnu/release/deps"
cfg=(--edition=2021 --target x86_64-unknown-linux-gnu -Ldependency="$d" -Ldependency="$deps/release/deps" \
     -Copt-level=3 -Cembed-bitcode=yes -Coverflow-checks=on -Awarnings)
for lib in serde const_hex alt_u256 bytes chrono serde_json rmp_serde tikv_jemallocator node115_alt_trading_action_deserialize; do
    f=("$d"/lib"$lib"-*.rlib)
    test "${#f[@]}" = 1
    cfg+=(--extern "$lib=${f[0]}")
done

rm -rf "$out" && mkdir -p "$out/rmp" "$out/json"
# 1. MessagePack two-crate build (0x18edd30, 0x31ed0f0, 0x4acfff0, 0x2f98810)
rustc +1.95.0 "${cfg[@]}" -Ccodegen-units=16 --crate-name da_lib --crate-type rlib --out-dir "$out/rmp" "$p/da_lib.rs"
rustc +1.95.0 "${cfg[@]}" -Ccodegen-units=16 --crate-name da_bin --extern "da_lib=$out/rmp/libda_lib.rlib" \
    -Clto=thin -Csave-temps -Clinker=true -Cllvm-args=-threads=3 --out-dir "$out/rmp" "$p/da_bin.rs"
find "$out/rmp" -name "*.bc" -delete

# 2. JSON StrRead 10-CGU build (0x1f5ab90)
rustc +1.95.0 "${cfg[@]}" -Ccodegen-units=10 --crate-name delayed_action_json \
    -Clto=thin -Csave-temps -Clinker=true -Cllvm-args=-threads=3 --out-dir "$out/json" "$p/json_driver.rs"
find "$out/json" -name "*.bc" -delete
