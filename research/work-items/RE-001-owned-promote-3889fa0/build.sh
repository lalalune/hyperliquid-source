#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
root=work/${1:?fresh output name}
mkdir "$root"
echo 'fn main() { state::anchor() }' > "$root/driver.rs"
for key in text bytes descending; do
    out="$root/$key"
    mkdir "$out"
    flags=(--edition=2024 -O --target x86_64-unknown-linux-gnu -Ccodegen-units=16
           -Csymbol-mangling-version=v0 -Coverflow-checks=yes --out-dir "$out" -Cembed-bitcode=yes)
    rustc +1.95.0 "${flags[@]}" --crate-name state --crate-type rlib --cfg "$key" "$p/lib.rs"
    rustc +1.95.0 "${flags[@]}" --crate-name driver --crate-type bin -Csave-temps -Clto=thin \
        -Clinker=true --extern state="$out/libstate.rlib" "$root/driver.rs"
done
