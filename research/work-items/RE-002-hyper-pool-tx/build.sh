#!/usr/bin/env bash
set -eu
p=$(dirname "$0")
for pass in a b; do
    dep=work/tls-shutdown-115/$pass/target/release/deps
    cmp research/work-items/RE-002-tls-shutdown-conversion/Cargo.lock "work/tls-shutdown-115/$pass/Cargo.lock"
    flags=(--edition=2021 -L "dependency=$dep" -Copt-level=3 -Coverflow-checks=yes)
    for name in hyper hyper_tls tokio tikv_jemallocator; do
        libs=("$dep"/lib"$name"-*.rlib)
        test "${#libs[@]}" = 1
        flags+=(--extern "$name=${libs[0]}")
    done
    dest=work/hyper-pool-tx-115/$pass
    mkdir -p "$dest"
    rustc +1.95.0 "${flags[@]}" --crate-name hl_tcell_bin -Ccodegen-units=7 -Csave-temps \
        -Clto=thin --out-dir "$dest" research/work-items/RE-002-hyper-task-cells/driver.rs
    mkdir -p "$dest/control"
    rustc +1.95.0 "${flags[@]}" --crate-name hl_tcell_bin -Ccodegen-units=16 -Csave-temps \
        -Clto=thin --out-dir "$dest/control" research/work-items/RE-002-hyper-task-cells/driver.rs
done
