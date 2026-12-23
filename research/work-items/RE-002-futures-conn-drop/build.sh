#!/usr/bin/env bash
set -eu
h=research/work-items/RE-002-node115-rust-vendor-wave6-census/w6_h2_hyper_tokio_exact
p=work/futures-conn-115
mkdir -p "$p"
sed '/#\[global_allocator\]/,+1d;s/^fn main()/pub fn retain()/' "$h/src/main.rs" > "$p/heavy.rs"
cp research/work-items/RE-002-tokio-hyper-envelope/hdriver.rs "$p/main.rs"
export CARGO_BUILD_JOBS=5
for pass in a b; do
    base=$p/$pass
    mkdir -p "$base/w6"
    cp -r "$h"/{Cargo.toml,Cargo.lock,src} "$base/w6/"
    (cd "$base/w6" && RUSTFLAGS='-C save-temps' cargo +1.95.0 build --release --locked --offline --target x86_64-unknown-linux-gnu)
    dep=$base/w6/target/x86_64-unknown-linux-gnu/release/deps
    flags=(-L dependency=$base/w6/target/release/deps --edition=2021 -L "dependency=$dep" -Copt-level=3 -Coverflow-checks=yes)
    for name in futures_channel hyper hyper_tls tokio tikv_jemallocator axum bytes crossbeam_deque futures_util h2 http httparse native_tls parking_lot rayon serde_json slab smallvec tokio_native_tls tokio_util want; do
        libs=("$dep"/lib"$name"-*.rlib)
        test "${#libs[@]}" = 1
        flags+=(--extern "$name=${libs[0]}")
    done
    mode=heavy
    for units in 16 4; do
        d=$base/$mode-$units
        mkdir -p "$d"
        rustc +1.95.0 "${flags[@]}" --crate-name stream --crate-type rlib -Cembed-bitcode=yes -Ccodegen-units="$units" --out-dir "$d" "$p/$mode.rs"
        rustc +1.95.0 "${flags[@]}" --crate-name driver -Ccodegen-units=16 -Csave-temps -Clto=thin --extern stream="$d/libstream.rlib" --out-dir "$d" "$p/main.rs"
    done
done
