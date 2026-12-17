#!/usr/bin/env bash
# Run from repository root with a fresh work directory as argument.
set -euo pipefail
d=$(dirname "$0")
build=${1:?supply a fresh path under work}
mkdir "$build"
export CARGO_TARGET_DIR="$PWD/$build/deps" CARGO_BUILD_JOBS=4
manifest=research/work-items/RE-010-i3912-action-serializers-rmp0814/harness/Cargo.toml
target=x86_64-unknown-linux-gnu
rustc +1.95.0 --version
cargo +1.95.0 --version
sha256sum "${manifest%/*}/Cargo.lock" "$d/driver.rs"
RUSTFLAGS="-C save-temps" cargo +1.95.0 build --manifest-path "$manifest" \
    -p serde -p rmp-serde -p rmp -p tikv-jemallocator -p node115-alt-trading-action-serialize \
    --offline --locked --release --target "$target" >"$build/deps.log" 2>&1 || { tail -40 "$build/deps.log"; exit 1; }
deps="$CARGO_TARGET_DIR/$target/release/deps"
args=()
for name in node115_alt_trading_action_serialize serde rmp_serde rmp tikv_jemallocator; do
    libs=("$deps"/lib"$name"-*.rlib)
    test "${#libs[@]}" = 1
    args+=(--extern "$name=${libs[0]}")
done
for mode in six seven shared fewer; do
    opts=(-Ccodegen-units=6)
    case "$mode" in
        seven) opts=(-Ccodegen-units=7) ;;
        shared|fewer) opts+=(--cfg "$mode") ;;
    esac
    mkdir "$build/$mode"
    rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Csave-temps \
        --target "$target" --crate-name tagged_arm_rmp "${args[@]}" -L "dependency=$deps" \
        -L "dependency=$CARGO_TARGET_DIR/release/deps" --out-dir "$build/$mode" "${opts[@]}" "$d/driver.rs"
    echo "$mode"
    nm -S --radix=d -C "$build/$mode/tagged_arm_rmp" | grep -E '(CreateVault|CancelByCloid|Liquidate|TrailingStopOrder)Action>::serialize' | cut -d' ' -f2,4- | sed -E 's/ .*::([A-Za-z]+Action)>::serialize/ \1/'
done
