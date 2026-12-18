#!/usr/bin/env bash
# Build independent Rust only. No captured executable is invoked.
set -euo pipefail
here=research/work-items/RE-005-i3912-action-payload-data
harness=research/work-items/RE-010-alt-action-serializers/harness
out=${1:-work/action-wire-115/payload-data}
triple=x86_64-unknown-linux-gnu
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$out/target}"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-3}"
rustc +1.95.0 -Vv
cargo +1.95.0 --version
RUSTFLAGS="-C save-temps" cargo +1.95.0 build --offline --locked --release --target "$triple" \
    --manifest-path "$harness/Cargo.toml" -p node115-alt-trading-action-serialize \
    -p serde -p tikv-jemallocator -p rmp-serde
deps="$CARGO_TARGET_DIR/$triple/release/deps"
args=(--edition=2021 --target "$triple" --crate-name fee_trial -Copt-level=3 -Coverflow-checks=yes
      -Clto=thin -Ccodegen-units=3 -L "dependency=$deps" -L "dependency=$CARGO_TARGET_DIR/release/deps")
for name in serde rmp_serde tikv_jemallocator node115_alt_trading_action_serialize; do
    libs=("$deps"/lib"$name"-*.rlib)
    test "${#libs[@]}" -eq 1 && test -f "${libs[0]}" || exit 1
    args+=(--extern "$name=${libs[0]}")
done
for run in first second; do
    mkdir -p "$out"
    mkdir "$out/$run"
    rustc +1.95.0 "${args[@]}" -Csave-temps --out-dir "$out/$run" "$here/trial.rs"
done
rustc +1.95.0 "${args[@]}" --test -o "$out/check" "$here/trial.rs"
"$out/check"
