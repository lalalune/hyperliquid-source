#!/usr/bin/env bash
set -eu
p=$(dirname "$0")
mkdir -p work/tokio-envelope-115/src
cp "$p"/{https,hdriver}.rs work/tokio-envelope-115/src/
for pass in a b; do
    dep=work/tls-shutdown-115/$pass/target/release/deps
    flags=(--edition=2021 -L "dependency=$dep" -Copt-level=3 -Coverflow-checks=yes)
    for name in hyper hyper_tls tokio tikv_jemallocator; do
        libs=("$dep"/lib"$name"-*.rlib)
        test "${#libs[@]}" = 1
        flags+=(--extern "$name=${libs[0]}")
    done
    for units in 16 4; do
        d=work/tokio-envelope-115/$pass/$units
        mkdir -p "$d"
        rustc +1.95.0 "${flags[@]}" --crate-name stream --crate-type rlib -Cembed-bitcode=yes \
            -Ccodegen-units="$units" --out-dir "$d" work/tokio-envelope-115/src/https.rs
        rustc +1.95.0 "${flags[@]}" --crate-name driver -Ccodegen-units=16 -Csave-temps \
            -Clto=thin --extern stream="$d/libstream.rlib" --out-dir "$d" work/tokio-envelope-115/src/hdriver.rs
    done
done
