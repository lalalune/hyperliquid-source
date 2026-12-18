#!/usr/bin/env bash
set -eu
packet=$(dirname "$0")
src=research/work-items/RE-001-node115-foundation-notify-owner/main.rs
alloc=research/work-items/RE-008-node115-consensus-identity-batch-23/source/node.rs
CARGO_PROFILE_RELEASE_LTO=thin cargo +1.95.0 build --manifest-path src/node115-base/Cargo.toml \
    --features tokio-supervision --locked --offline --release -j4 --target-dir "$1/deps"
for kind in probe rename; do
    d=$1/$kind
    mkdir -p "$d"
    {
        echo 'pub type Validators = std::collections::BTreeSet<[u8; 20]>;'
        sed -e '/^#\[global_allocator\]/,+1d' \
            -e '/pub struct Wide/s/pub \[u64; 3\]/pub usize, pub u64, pub fn() -> bool/' \
            -e '/pub struct Root/s/pub \[u64; 3\]/pub u8, pub u64, pub f64/' \
            -e '/^#\[inline(never)\]$/,/^const _: () = {/d' \
            -e '/^    assert!(size_of/i const _: () = {' -e 's/Root, 1/Root, 3/' "$src"
        echo '#[inline(never)]
pub fn release(a: Arc<Validators>, b: Arc<Root>) { drop((a, b)) }'
    } >"$d/base.rs"
    sed -n '/^use std::alloc/,/^static ALLOC/p' "$alloc" >"$d/node.rs"
    cat "$packet/metrics.rs" >>"$d/node.rs"
    if [[ $kind == rename ]]; then
        sed -i 's/consensus_validator_tx_bytes/consensus_validator_rx_bytes/' "$d/node.rs"
    fi
    (
        cd "$d"
        deps=../deps/release/deps
        lib=("$deps"/libnode115_base-*.rlib)
        test "${#lib[@]}" = 1
        args=(rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Clto=thin
              -Ldependency="$deps" --extern=node115_base="${lib[0]}" -Aunused-imports)
        "${args[@]}" --crate-type=rlib -Ccodegen-units=1 base.rs
        "${args[@]}" -Csave-temps -Cllvm-args=-threads=4 -Ccodegen-units=16 --extern=base=libbase.rlib \
            -Clink-arg=-Wl,--unresolved-symbols=ignore-all -Cllvm-args=-inline-threshold=75 node.rs
    )
done

# Put the same writer drop in this crate so both its normal and unwind calls are direct.
mkdir "$1/local"
cp "$1/probe/"{base,node}.rs "$1/local/"
(
    cd "$1/local"
    echo 'mod base;' >>node.rs
    deps=../deps/release/deps
    lib=("$deps"/libnode115_base-*.rlib)
    rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Clto=thin \
        -Ldependency="$deps" --extern=node115_base="${lib[0]}" -Aunused-imports \
        -Csave-temps -Cllvm-args=-threads=4 -Ccodegen-units=16 \
        -Clink-arg=-Wl,--unresolved-symbols=ignore-all -Cllvm-args=-inline-threshold=100 node.rs
)
