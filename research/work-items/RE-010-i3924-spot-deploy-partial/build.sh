#!/bin/sh
# Offline rebuild of the Inner::spot_deploy candidate. Usage: sh build.sh OUTDIR (run from the repository root).
set -e
D=research/work-items/RE-010-i3924-spot-deploy-partial/harness
O=${1:?outdir}; mkdir -p "$O"
F="-Copt-level=3 -Coverflow-checks=yes --edition 2021 -Ccodegen-units=16 -Clto=thin"
rustc +1.95.0 $F --crate-type=rlib --crate-name=ext --out-dir "$O" -Awarnings $D/ext.rs
rustc +1.95.0 $F --extern ext="$O"/libext.rlib --crate-type=bin --crate-name=sd -o "$O"/sd -Awarnings $D/main.rs
