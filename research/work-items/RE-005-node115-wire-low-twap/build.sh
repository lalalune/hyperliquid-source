#!/usr/bin/env bash
# From the repository root. Build two independent local ELFs, then run only Rust tests.
set -euo pipefail
d=$(dirname "$0")
manifest=research/work-items/RE-010-i3912-action-serializers-rmp0814/harness/Cargo.toml
triple=x86_64-unknown-linux-gnu
out=${1:-work/wire-low-twap}
mkdir -p "$out"
rustc +1.95.0 -V
cargo +1.95.0 -V
for rep in 1 2; do
    mkdir "$out/$rep"
    dir=$(realpath "$out/$rep")
    export CARGO_HOME="$dir/home" CARGO_TARGET_DIR="$dir/target"
    mkdir "$CARGO_HOME"
    RUSTFLAGS="-C save-temps" cargo +1.95.0 build --quiet --offline --locked --release \
        --manifest-path "$manifest" --target "$triple" -p node115-alt-trading-action-serialize \
        -p serde -p tikv-jemallocator -p rmp-serde -p rmp
    dec="$dir/decimal/$triple/release/deps"
    CARGO_TARGET_DIR="$dir/decimal" RUSTFLAGS="-Cembed-bitcode=yes" cargo +1.95.0 build \
        --quiet --offline --locked --release --target "$triple" \
        --manifest-path src/action-dispatch/Cargo.toml -p rust_decimal
    decimal=("$dec"/librust_decimal-*.rlib)
    test "${#decimal[@]}" = 1
    deps="$dir/target/$triple/release/deps"
    args=(--edition=2021 --target "$triple" --crate-name wire -Copt-level=3
          -Coverflow-checks=yes -Clto=thin -Ccodegen-units=19 -Cstrip=debuginfo -Clink-arg=-Wl,--emit-relocs
          -L "dependency=$dec" --extern "rust_decimal=${decimal[0]}"
          -L "dependency=$deps" -L "dependency=$dir/target/release/deps")
    for name in node115_alt_trading_action_serialize serde rmp_serde rmp tikv_jemallocator; do
        libs=("$deps"/lib"$name"-*.rlib)
        test "${#libs[@]}" = 1
        args+=(--extern "$name=${libs[0]}")
    done
    rustc +1.95.0 "${args[@]}" -Csave-temps --out-dir "$dir" "$d/driver.rs"
    sha256sum "$dir/wire" | cut -d' ' -f1
done
rustc +1.95.0 "${args[@]}" --test -o "$dir/tests" "$d/driver.rs"
"$dir/tests"
