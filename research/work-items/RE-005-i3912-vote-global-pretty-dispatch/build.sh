#!/usr/bin/env bash
set -euo pipefail
d=$(dirname "$0")
out=${1:?fresh directory under work}
mkdir "$out"
target=x86_64-unknown-linux-gnu
manifest=research/work-items/RE-010-i3912-action-serializers-rmp0814/harness/Cargo.toml
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/$out/deps}" CARGO_BUILD_JOBS=1
rustc +1.95.0 --version
cargo +1.95.0 --version
sha256sum "${manifest%/*}/Cargo.lock" "$d/driver.rs" research/work-items/RE-005-i3912-pretty-force-epoch/profile.py
RUSTFLAGS="-C save-temps" cargo +1.95.0 build --manifest-path "$manifest" \
    -p serde -p rmp-serde -p rmp -p tikv-jemallocator -p node115-alt-trading-action-serialize \
    --offline --locked --release --target "$target" >"$out/deps.log" 2>&1 || { tail -30 "$out/deps.log"; exit 1; }
deps="$CARGO_TARGET_DIR/$target/release/deps"
libraries() {
    args=()
    for name in "$@"; do
        libs=("$deps"/lib"$name"-*.rlib)
        test "${#libs[@]}" = 1 && test -f "${libs[0]}" || exit 1
        args+=(--extern "$name=${libs[0]}")
    done
}
dep=$deps
flags=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes --target "$target" -L "dependency=$dep")
mkdir "$out/json"
cp -r src/node-runtime/vendor/serde_json-1.0.154/src "$out/json/"
args=()
for name in serde_core itoa memchr zmij; do
    args+=(--extern "$name=$(echo "$dep"/lib"$name"-*.rlib)")
done
python3 research/work-items/RE-005-i3912-pretty-force-epoch/profile.py "$out/json/src" ordinary
sed -i 's/write_part(writer, /writer.write_all(/g;s/begin_object(\&mut self.writer)/begin_object(\&mut *self.writer)/g' "$out/json/src/ser.rs"
sed -i "80,94s/        out.end()/        std::hint::black_box(out.end())/" "$out/json/src/ser.rs"

mode=json
rustc +1.95.0 "${flags[@]}" --crate-name serde_json --crate-type lib -Cembed-bitcode=yes \
    --remap-path-prefix="$out/$mode=pretty-vote" "${args[@]}" \
    --cfg 'feature="raw_value"' --cfg 'feature="std"' --cfg 'feature="unbounded_depth"' \
    --cfg 'fast_arithmetic="64"' --out-dir "$out/$mode" "$out/$mode/src/lib.rs"
sha256sum "$out/json/src/"{ser,error}.rs
libraries node115_alt_trading_action_serialize serde tikv_jemallocator
for mode in retained infer promote; do
    mkdir "$out/$mode"
    RUSTC_BOOTSTRAP=vote rustc +1.95.0 "${flags[@]}" -L "dependency=$CARGO_TARGET_DIR/release/deps" -Clto=thin -Csave-temps \
        -Cllvm-args=-inline-threshold=225 -Cllvm-args=-inlinehint-threshold=225 \
        --crate-name vote "${args[@]}" --extern "serde_json=$out/json/libserde_json.rlib" \
        --out-dir "$out/$mode" "$d/driver.rs" -Ccodegen-units=1 --cfg "$mode"
    nm -SC --radix=d "$out/$mode/vote" | grep 'VoteGlobalAction as'
done
