#!/usr/bin/env bash
# Only the independent Rust test binaries run.
set -euo pipefail
p=research/work-items/RE-005-i3912-action-evm-pretty
h=research/work-items/RE-010-alt-action-serializers/harness
triple=x86_64-unknown-linux-gnu
out=${1:-work/action-wire-115/evm-pretty}
mkdir -p "$out"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$out/target}"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-3}"
rustc +1.95.0 -Vv
cargo +1.95.0 --version
RUSTFLAGS="-C save-temps" cargo +1.95.0 build --offline --locked --release --target "$triple" \
    --manifest-path "$h/Cargo.toml" -p node115-alt-trading-action-serialize \
    -p serde -p tikv-jemallocator -p rmp-serde
deps="$CARGO_TARGET_DIR/$triple/release/deps"
args=(--edition=2021 --target "$triple" --crate-name entry_probe -Copt-level=3 -Coverflow-checks=yes
      -Clto=thin -L "dependency=$deps" -L "dependency=$CARGO_TARGET_DIR/release/deps")
for name in const_hex serde serde_json tikv_jemallocator node115_alt_trading_action_serialize; do
    libs=("$deps"/lib"$name"-*.rlib)
    test "${#libs[@]}" -eq 1 && test -f "${libs[0]}" || exit 1
    args+=(--extern "$name=${libs[0]}")
done
for run in first second control; do
    opt=()
    if [[ $run == control ]]; then opt+=(--cfg control); fi
    for units in 1 4; do
        if [[ $run == control && $units == 1 ]]; then continue; fi
        dir="$out/$run-$units"
        mkdir "$dir"
        echo "compiling $run units=$units"
        rustc +1.95.0 "${args[@]}" "${opt[@]}" -Ccodegen-units="$units" -Csave-temps --out-dir "$dir" "$p/pretty.rs"
    done
    if [[ $run != second ]]; then
        rustc +1.95.0 "${args[@]}" "${opt[@]}" --test -o "$out/$run-4/check" "$p/pretty.rs"
        "$out/$run-4/check"
    fi
done
