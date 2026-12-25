#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
root=work/${1:?fresh directory}
mkdir "$root"
for units in 16 8; do
    for key in empty payload tuple; do
        if [[ "$key" == tuple && "$units" == 8 ]]; then continue; fi
        out="$root/$key-$units"
        mkdir "$out"
        flags=(--edition=2021 -O --target x86_64-unknown-linux-gnu -Ccodegen-units="$units"
               -Csymbol-mangling-version=v0 -Coverflow-checks=yes --out-dir "$out" -Cembed-bitcode=yes)
        if [[ "$key" == tuple ]]; then flags+=(--cfg payload); fi
        rustc +1.95.0 "${flags[@]}" --crate-name state --crate-type rlib --cfg "$key" "$p/lib.rs"
        rustc +1.95.0 "${flags[@]}" --crate-name driver --crate-type bin -Csave-temps -Clto=thin \
            -Clinker=true --extern state="$out/libstate.rlib" "$p/driver.rs"
    done
done
