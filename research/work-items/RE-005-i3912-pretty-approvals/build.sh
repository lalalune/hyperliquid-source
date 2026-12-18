#!/usr/bin/env bash
set -euo pipefail
d=$(dirname "$0")
out=${1:?fresh directory under work}
mkdir "$out"
target=x86_64-unknown-linux-gnu
manifest=research/work-items/RE-010-i3912-action-serializers-rmp0814/harness/Cargo.toml
export CARGO_TARGET_DIR="$PWD/$out/deps" CARGO_BUILD_JOBS=4
rustc +1.95.0 --version
cargo +1.95.0 --version
sha256sum "${manifest%/*}/Cargo.lock" "$d/driver.rs" research/work-items/RE-005-i3912-pretty-address/profile.py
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
cp -r src/node-runtime/vendor/serde_json-1.0.154/src "$out/src"
python3 research/work-items/RE-005-i3912-pretty-address/profile.py "$out/src"
sha256sum "$out"/src/{ser,error}.rs
libraries serde_core itoa memchr zmij
flags=(--remap-path-prefix="$out=pretty-approvals" --edition=2021 -Copt-level=3 -Coverflow-checks=yes --target "$target" -L "dependency=$deps")
rustc +1.95.0 "${flags[@]}" --crate-name serde_json --crate-type lib -Cembed-bitcode=yes \
    "${args[@]}" --cfg 'feature="raw_value"' --cfg 'feature="std"' --cfg 'feature="unbounded_depth"' \
    --cfg 'fast_arithmetic="64"' --out-dir "$out" "$out/src/lib.rs"
libraries node115_alt_trading_action_serialize serde rmp_serde rmp tikv_jemallocator
for mode in 250 245; do
    mkdir "$out/$mode"
    temps=()
    if [[ "$mode" == 250 ]]; then temps=(-Csave-temps); fi
    rustc +1.95.0 "${flags[@]}" -Clto=thin "${temps[@]}" --crate-name tagged_arm_rmp \
        --extern "serde_json=$out/libserde_json.rlib" "${args[@]}" -L "dependency=$CARGO_TARGET_DIR/release/deps" \
        --out-dir "$out/$mode" "$d/driver.rs" -Ccodegen-units=16 -Cllvm-args=-inline-threshold="$mode"
    echo "Threshold $mode"
    nm -S --radix=d -C "$out/$mode/tagged_arm_rmp" | grep -E '(ApproveAgent3|ApproveBuilderFee|GovVote|UserSetAbstraction|VoteEthFinalizedWithdrawal|ValidatorSignWithdrawal)Action>::serialize'
done
