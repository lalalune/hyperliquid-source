#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
base=research/work-items/RE-006-node115-orderbook-twap-writers
for mode in stock; do
    r=$1/$mode
    mkdir -p "$r"
    cp -R "$base/harness" "$r/"
    sed -i 's|../../RE-012-|../../../../research/work-items/RE-012-|g' "$r/harness/Cargo.toml"
    cargo +1.95.0 rustc --release --offline --locked -j 4 --target-dir "$r/target" \
        --bin named --manifest-path "$r/harness/Cargo.toml" -- -Ccodegen-units=16
    d=$r/target/release/deps
    args=()
    for dep in rmp rmp_serde chrono serde; do
        files=("$d/lib$dep"-*.rlib)
        test "${#files[@]}" = 1
        args+=(--extern "$dep=${files[0]}")
    done
    h=research/work-items/RE-004-node115-order-record-writers/harness/u/src/lib.rs
    rustc +1.95.0 -O --edition=2021 -Coverflow-checks=yes -Cembed-bitcode=yes --crate-name=hex_text --crate-type=rlib --out-dir="$r" "$h"
    map=research/work-items/RE-002-node115-trading-state-encoders/harness/l/src/l1_map.rs
    sed "s/    pub fn iter/    #[inline(always)] pub fn iter/" "$map" >"$r/l1_map.rs"
    cp "$p/proposal.rs" "$r/proposal.rs"
    args+=(--cfg 'feature="inline-maps"' --extern hex_text="$r/libhex_text.rlib")
    rustc +1.95.0 -O --edition=2021 -Coverflow-checks=yes -Clto=thin -Cllvm-args=-threads=4 \
        -Csave-temps -Clinker=true -Ldependency="$d" "${args[@]}" --crate-name=opt \
        --out-dir="$r" -Ccodegen-units=16 "$r/proposal.rs"
    nm -S -C "$r"/opt.opt*.rcgu.o | grep ' T .*opt::Proposal'
done
