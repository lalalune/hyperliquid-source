#!/usr/bin/env bash
# Only the independent Rust test binaries run.
set -euo pipefail
p=research/work-items/RE-005-i3912-action-evm-json
h=research/work-items/RE-010-alt-action-serializers/harness
triple=x86_64-unknown-linux-gnu
out=${1:-work/action-wire-115/evm-json}
mkdir -p "$out"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$out/target}"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-3}"
rustc +1.95.0 -Vv
cargo +1.95.0 --version
RUSTFLAGS="-C save-temps" cargo +1.95.0 build --offline --locked --release --target "$triple" \
    --manifest-path "$h/Cargo.toml" -p node115-alt-trading-action-serialize \
    -p serde -p tikv-jemallocator -p rmp-serde
deps="$CARGO_TARGET_DIR/$triple/release/deps"
args=(--edition=2021 --target "$triple" --crate-name evm_json -Copt-level=3 -Coverflow-checks=yes
      -Clto=thin -Ccodegen-units=1 -L "dependency=$deps" -L "dependency=$CARGO_TARGET_DIR/release/deps")
for name in const_hex serde serde_json tikv_jemallocator; do
    libs=("$deps"/lib"$name"-*.rlib)
    test "${#libs[@]}" -eq 1 && test -f "${libs[0]}" || exit 1
    args+=(--extern "$name=${libs[0]}")
done
for run in first second control; do
    mkdir "$out/$run"
    opt=()
    if [[ $run == control ]]; then opt+=(--cfg control); fi
    rustc +1.95.0 "${args[@]}" "${opt[@]}" -Csave-temps --out-dir "$out/$run" "$p/writer.rs"
    if [[ $run != second ]]; then
        rustc +1.95.0 "${args[@]}" "${opt[@]}" --test -o "$out/$run/check" "$p/writer.rs"
        "$out/$run/check"
    fi
done
