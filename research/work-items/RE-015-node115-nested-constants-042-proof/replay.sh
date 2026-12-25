#!/usr/bin/env bash
set -euo pipefail
packet=$(dirname "$0")
mkdir -p work/042
rustc +1.95.0 -V
for pass in 1 2; do
    rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes --crate-name gconst_gc --crate-type=rlib src/global-constants/identity/chain_debug/gc/src/lib.rs -o work/042/libgconst_gc.rlib
    rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Clto=thin -Clink-arg=-Wl,--emit-relocs --extern gconst_gc=work/042/libgconst_gc.rlib "$packet/probe.rs" -o work/042/probe
    sha256sum work/042/probe
    if [[ $pass == 1 ]]; then
        cp work/042/probe work/042/first
    else
        cmp work/042/first work/042/probe
    fi
done
python3 -B "$packet/verify.py"
