#!/usr/bin/env bash
set -eu
base=work/tokio-envelope-115
for pass in a b;do
    d=$base/$pass/17
    dep=work/tls-shutdown-115/$pass/target/release/deps
    mkdir -p "$d"
    flags=(--edition=2021 -L "dependency=$dep" -Copt-level=3 -Coverflow-checks=yes)
    for name in hyper hyper_tls tokio tikv_jemallocator;do
        libs=("$dep"/lib"$name"-*.rlib)
        test "${#libs[@]}" = 1
        flags+=(--extern "$name=${libs[0]}")
    done
    rustc +1.95.0 "${flags[@]}" --crate-name stream --crate-type rlib -Cembed-bitcode=yes \
        -Ccodegen-units=17 --out-dir "$d" "$base/src/https.rs"
    rustc +1.95.0 "${flags[@]}" --crate-name driver -Ccodegen-units=16 -Csave-temps \
        -Clto=thin --extern stream="$d/libstream.rlib" --out-dir "$d" "$base/src/hdriver.rs"
done
