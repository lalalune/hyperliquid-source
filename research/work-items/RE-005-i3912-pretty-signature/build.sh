#!/usr/bin/env bash
set -euo pipefail
d=$(dirname "$0")
out=${1:?fresh directory under work}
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
deps="$CARGO_TARGET_DIR/$target/release/deps"
libraries() {
    args=()
    for name in "$@"; do
        libs=("$deps"/lib"$name"-*.rlib)
        test "${#libs[@]}" = 1 && test -f "${libs[0]}" || exit 1
        args+=(--extern "$name=${libs[0]}")
    done
}
for mode in ordinary swap; do
mkdir "$out/$mode"
cp "$d/driver.rs" "$out/$mode/"
if [[ "$mode" == swap ]]; then
    sed -i -e 's/"r", &self.r/"r", \&self.s/' -e 's/"s", &self.s/"s", \&self.r/' "$out/$mode/driver.rs"
    grep -Fq '"r", &self.s' "$out/$mode/driver.rs"
    grep -Fq '"s", &self.r' "$out/$mode/driver.rs"
fi
cp -r src/node-runtime/vendor/serde_json-1.0.154/src "$out/$mode/src"
python3 "$d/profile.py" "$out/$mode/src" forced
sha256sum "$out/$mode"/src/{ser,error}.rs
libraries serde_core itoa memchr zmij
flags=(--remap-path-prefix="$out=pretty-signature" --edition=2021 -Copt-level=3 -Coverflow-checks=yes --target "$target" -L "dependency=$deps")
rustc +1.95.0 "${flags[@]}" --crate-name serde_json --crate-type lib -Cembed-bitcode=yes \
    "${args[@]}" --cfg 'feature="raw_value"' --cfg 'feature="std"' --cfg 'feature="unbounded_depth"' \
    --cfg 'fast_arithmetic="64"' --out-dir "$out/$mode" "$out/$mode/src/lib.rs"
libraries node115_alt_trading_action_serialize serde rmp_serde rmp tikv_jemallocator
    temps=()
    if [[ "$mode" == ordinary ]]; then temps=(-Csave-temps); fi
    rustc +1.95.0 "${flags[@]}" -Clto=thin "${temps[@]}" --crate-name tagged_arm_rmp \
        --extern "serde_json=$out/$mode/libserde_json.rlib" "${args[@]}" -L "dependency=$CARGO_TARGET_DIR/release/deps" \
        --out-dir "$out/$mode" "$out/$mode/driver.rs" -Ccodegen-units=2
    echo "signature $mode"
    nm -S --radix=d -C "$out/$mode/tagged_arm_rmp" | grep -E 'Signature.*serialize'
done
