#!/usr/bin/env bash
set -euo pipefail
d=$(dirname "$0")
out=${1:?supply a fresh build directory under work/}
mkdir "$out"
target=x86_64-unknown-linux-gnu
manifest=research/work-items/RE-010-i3912-action-serializers-rmp0814/harness/Cargo.toml
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/$out/deps}" CARGO_BUILD_JOBS=2
rustc +1.95.0 --version
cargo +1.95.0 --version
sha256sum "${manifest%/*}/Cargo.lock" "$d/driver.rs" "$d/profile.py"
RUSTFLAGS="-C save-temps" cargo +1.95.0 build --manifest-path "$manifest" \
    -p serde -p rmp-serde -p rmp -p tikv-jemallocator -p node115-alt-trading-action-serialize \
    --offline --locked --release --target "$target" >"$out/deps.log" 2>&1 || { tail -30 "$out/deps.log"; exit 1; }
dep="$CARGO_TARGET_DIR/$target/release/deps"
host="$CARGO_TARGET_DIR/release/deps"
flags=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes --target "$target" -L "dependency=$dep")
mkdir "$out/serde" "$out/json"
cp -r src/node-runtime/vendor/serde-1.0.229/src "$out/serde/"
cp -r src/node-runtime/vendor/serde_json-1.0.154/src "$out/json/"
export OUT_DIR=$(echo "$CARGO_TARGET_DIR"/"$target"/release/build/serde-*/out)
sed -i '38s/^struct/pub struct/' "$out/serde/src/private/ser.rs"
sha256sum "$out/serde/src/private/ser.rs"
rustc +1.95.0 "${flags[@]}" --crate-name serde --crate-type lib -Cembed-bitcode=yes \
    --cfg 'feature="derive"' --cfg 'feature="serde_derive"' --cfg 'feature="std"' \
    --extern serde_core=$(echo "$dep"/libserde_core-*.rlib) --extern serde_derive=$(echo "$host"/libserde_derive-*.so) \
    -L "dependency=$host" --out-dir "$out/serde" "$out/serde/src/lib.rs"
args=()
for name in serde_core itoa memchr zmij; do
    args+=(--extern "$name=$(echo "$dep"/lib"$name"-*.rlib)")
done
profile=research/work-items/RE-005-i3912-pretty-force-epoch/profile.py
python3 "$profile" "$out/json/src" ordinary
for mode in ordinary indirect; do
    mkdir "$out/$mode"
    cp -r "$out/json/src" "$out/$mode/"
    python3 "$d/profile.py" "$out/$mode/src" "$mode"
    sha256sum "$out/$mode/src/"{ser,error}.rs
    rustc +1.95.0 "${flags[@]}" --crate-name serde_json --crate-type lib -Cembed-bitcode=yes \
        --remap-path-prefix="$out/$mode=pretty-hip3-newtype" "${args[@]}" \
        --cfg 'feature="raw_value"' --cfg 'feature="std"' --cfg 'feature="unbounded_depth"' \
        --cfg 'fast_arithmetic="64"' --out-dir "$out/$mode" "$out/$mode/src/lib.rs"
    temps=()
    if [[ $mode = ordinary ]]; then temps=(-Csave-temps); fi
    rustc +1.95.0 "${flags[@]}" -Clto=thin "${temps[@]}" --crate-name tagged_arm_rmp \
        --extern "serde_json=$out/$mode/libserde_json.rlib" --extern "serde=$out/serde/libserde.rlib" \
        --extern node115_alt_trading_action_serialize=$(echo "$dep"/libnode115_alt_trading_action_serialize-*.rlib) \
        --extern tikv_jemallocator=$(echo "$dep"/libtikv_jemallocator-*.rlib) -L "dependency=$host" \
        --out-dir "$out/$mode" "$d/driver.rs" -Ccodegen-units=2 -Cllvm-args=-inlinehint-threshold=225
    echo "$mode"
    nm -S --radix=d -C "$out/$mode/tagged_arm_rmp" | grep -E 'TaggedSerializer.*serialize_newtype_variant'
done
mkdir "$out/vector"
rustc +1.95.0 "${flags[@]}" -Clto=thin --cfg vector --crate-name tagged_arm_rmp \
        --extern "serde_json=$out/ordinary/libserde_json.rlib" --extern "serde=$out/serde/libserde.rlib" \
        --extern node115_alt_trading_action_serialize=$(echo "$dep"/libnode115_alt_trading_action_serialize-*.rlib) \
        --extern tikv_jemallocator=$(echo "$dep"/libtikv_jemallocator-*.rlib) -L "dependency=$host" \
        --out-dir "$out/vector" "$d/driver.rs" -Ccodegen-units=2 -Cllvm-args=-inlinehint-threshold=225
echo "vector"
nm -S --radix=d -C "$out/vector/tagged_arm_rmp" | grep -E 'TaggedSerializer.*serialize_newtype_variant'
