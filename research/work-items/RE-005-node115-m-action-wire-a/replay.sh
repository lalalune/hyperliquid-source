#!/usr/bin/env bash
set -euo pipefail
d=research/work-items/RE-005-i3912-pretty-trailing-stop
p=$(dirname "$0")
out=$(mktemp -d work/aw.XXXXXXXX)
export CARGO_TARGET_DIR=$PWD/$out/deps
target=x86_64-unknown-linux-gnu
manifest=research/work-items/RE-010-i3912-action-serializers-rmp0814/harness/Cargo.toml
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/$out/deps}" CARGO_BUILD_JOBS=2
rustc +1.95.0 --version
cargo +1.95.0 --version
sha256sum "${manifest%/*}/Cargo.lock" "$p/driver.rs" "$d/profile.py"
RUSTFLAGS="-C save-temps" cargo +1.95.0 build --manifest-path "$manifest" \
    -p serde -p rmp-serde -p rmp -p tikv-jemallocator -p node115-alt-trading-action-serialize \
    --offline --locked --release --target "$target" >"$out/deps.log" 2>&1 || { tail -30 "$out/deps.log"; exit 1; }
dep="$CARGO_TARGET_DIR/$target/release/deps"
host="$CARGO_TARGET_DIR/release/deps"
flags=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes --target "$target" -L "dependency=$dep")
mkdir "$out/serde" "$out/json"
cp -r src/node-runtime/vendor/serde-1.0.229/src "$out/serde/"
cp -r src/node-runtime/vendor/serde_json-1.0.154/src "$out/json/"
python3 "$d/../RE-005-i3912-pretty-force-epoch/profile.py" "$out/json/src" ordinary
python3 "$d/profile.py" "$out"
sha256sum "$out/serde/src/private/ser.rs" "$out/json/src/"{ser,error}.rs
export OUT_DIR=$(echo "$CARGO_TARGET_DIR"/"$target"/release/build/serde-*/out)
rustc +1.95.0 "${flags[@]}" --crate-name serde --crate-type lib -Cembed-bitcode=yes \
    --cfg 'feature="derive"' --cfg 'feature="serde_derive"' --cfg 'feature="std"' \
    --extern serde_core=$(echo "$dep"/libserde_core-*.rlib) --extern serde_derive=$(echo "$host"/libserde_derive-*.so) \
    -L "dependency=$host" --out-dir "$out/serde" "$out/serde/src/lib.rs"
args=()
for name in serde_core itoa memchr zmij; do
    args+=(--extern "$name=$(echo "$dep"/lib"$name"-*.rlib)")
done
rustc +1.95.0 "${flags[@]}" --crate-name serde_json --crate-type lib -Cembed-bitcode=yes \
    --remap-path-prefix="$out/json=pretty-trailing" "${args[@]}" \
    --cfg 'feature="raw_value"' --cfg 'feature="std"' --cfg 'feature="unbounded_depth"' \
    --cfg 'fast_arithmetic="64"' --out-dir "$out/json" "$out/json/src/lib.rs"
mode=test
mkdir "$out/$mode"
cp "$p/driver.rs" "$out/$mode/"
    rustc +1.95.0 "${flags[@]}" -Clto=thin -Csave-temps --crate-name tagged_arm_rmp \
        --extern "serde_json=$out/json/libserde_json.rlib" --extern "serde=$out/serde/libserde.rlib" \
        --extern tikv_jemallocator=$(echo "$dep"/libtikv_jemallocator-*.rlib) -L "dependency=$host" \
        --out-dir "$out/$mode" "$out/$mode/driver.rs" -Ccodegen-units=2 -Cllvm-args=-inlinehint-threshold=225
rustc +1.95.0 "${flags[@]}" --test "$p/driver.rs" -o "$out/tests" \
    --extern "serde_json=$out/json/libserde_json.rlib" --extern "serde=$out/serde/libserde.rlib" \
    --extern tikv_jemallocator=$(echo "$dep"/libtikv_jemallocator-*.rlib) -L "dependency=$host"
"$out/tests"
python3 -B "$p/check.py" "$out/$mode"
