#!/usr/bin/env bash
# From the repository root. Build two independent local ELFs, then run only Rust tests.
set -euo pipefail
d=research/work-items/RE-005-node115-wire-low-grouping
manifest=research/work-items/RE-010-i3912-action-serializers-rmp0814/harness/Cargo.toml
triple=x86_64-unknown-linux-gnu
out=${1:-work/wire-low-grouping}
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
        -p serde -p tikv-jemallocator -p rmp-serde -p rmp -p serde_json
    deps="$dir/target/$triple/release/deps"
    args=(--edition=2021 --target "$triple" --crate-name wire -Copt-level=3
          -Coverflow-checks=yes -Clto=thin -Ccodegen-units=16 -Cstrip=debuginfo -Clink-arg=-Wl,--emit-relocs
          -L "dependency=$deps" -L "dependency=$dir/target/release/deps")
    for name in node115_alt_trading_action_serialize serde serde_json rmp_serde rmp tikv_jemallocator; do
        libs=("$deps"/lib"$name"-*.rlib)
        test "${#libs[@]}" = 1
        args+=(--extern "$name=${libs[0]}")
    done
    rustc +1.95.0 "${args[@]}" --out-dir "$dir" "$d/driver.rs"
    if [ "$rep" = 1 ]; then
        sed "s/use grouping::Grouping;/use grouping::GroupingSerde as Grouping;/" "$d/driver.rs" > "$dir/direct.rs"
        rustc +1.95.0 "${args[@]}" -o "$dir/direct" "$dir/direct.rs"
    fi
    sha256sum "$dir/wire" | cut -d' ' -f1
done
rustc +1.95.0 "${args[@]}" --test -o "$dir/tests" "$d/driver.rs"
"$dir/tests"
