#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(realpath "$1")
work=$(realpath "$2")
p="$root/research/work-items"
export CARGO_TARGET_DIR="$work/target" CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=1
deps="$CARGO_TARGET_DIR/release/deps"
cargo +1.95.0 build --release --locked --offline \
    --manifest-path "$p/RE-002-node115-vendored-p16-evmstate-entry/harness/Cargo.toml" \
    -p revm-context -p revm-context-interface -p alloy-primitives -p revm-state \
    -p revm-database-interface -p tikv-jemallocator
RUSTFLAGS=-Cembed-bitcode=yes cargo +1.95.0 build --release --locked --offline \
    --manifest-path "$p/RE-012-node115-rate-reload/Cargo.toml" -p anyhow
flags=(--edition=2024 -Copt-level=3 -Coverflow-checks=yes -Cembed-bitcode=yes -L dependency="$deps")
for crate in anyhow tikv_jemallocator revm_context_interface; do
    match=("$deps"/lib"$crate"-*.rlib)
    test "${#match[@]}" = 1 && test -f "${match[0]}" || exit 2
    flags+=(--extern "$crate=${match[0]}")
done
rust() { rustc +1.95.0 "${flags[@]}" "$@"; }
for variant in first second baseline; do
    out="$work/$variant"
    mkdir "$out"
    cd "$out"
    cp "$p/RE-011-node115-evm-queries-and-readers/engine.rs" .
    if test "$variant" = baseline; then
        sed '/^pub mod probes {/,$d' "$here/load.rs" >load.rs
    else
        cp "$here/load.rs" .
    fi
    printf 'fn main(){std::hint::black_box(load::load as *const ());}\n' >driver.rs
    rust -Ccodegen-units=16 --crate-type=rlib engine.rs
    rust -Ccodegen-units=4 --extern engine=libengine.rlib --crate-type=rlib -Clinker-plugin-lto load.rs
    # Object extraction only. The raw reader boundaries are provided separately below.
    rust -Ccodegen-units=16 --extern load=libload.rlib -L dependency=. --crate-type=bin \
        -Clto=thin -Clinker=true -Csave-temps driver.rs
done
cd "$work/first"
rust -Ccodegen-units=16 --extern load=libload.rlib --extern engine=libengine.rlib \
    -L dependency=. --crate-type=bin -Clto=thin "$here/runner.rs" -o "$work/runner"
# Semantic control. A reader that skips the account guard must fail on a
# projected case whose target observed an account lookup.
mkdir "$work/no-account-guard"
cd "$work/no-account-guard"
sed 's/if engine::account/if false \&\& engine::account/' "$here/load.rs" >load.rs
rust -Ccodegen-units=4 --extern engine="$work/first/libengine.rlib" --crate-type=rlib \
    -Clinker-plugin-lto load.rs
rust -Ccodegen-units=16 --extern load=libload.rlib --extern engine="$work/first/libengine.rlib" \
    -L dependency="$work/first" --crate-type=bin -Clto=thin "$here/runner.rs" -o "$work/no-guard"
