#!/usr/bin/env bash
set -euo pipefail
packet=research/work-items/RE-005-i3912-helper-startup-gate
out=$1
test ! -e "$out"
mkdir -p "$out"
rustc +1.95.0 -vV
flags=(--edition=2021 --target=x86_64-unknown-linux-gnu --crate-name=vault
       -Csymbol-mangling-version=v0 -Copt-level=3 -Coverflow-checks=on
       -Ccodegen-units=16 -Clto=thin -Csave-temps -Clinker=true "$packet/cache.rs")
# Do not link or run these probes. Unresolved dependencies are deliberate.
rustc +1.95.0 "${flags[@]}" -Cllvm-args=-inline-cold-callsite-threshold=75 --out-dir "$out"
if [[ ${2:-} == controls ]]; then
    mkdir "$out"/{locals,default}
    rustc +1.95.0 "${flags[@]}" -Cllvm-args=-inline-cold-callsite-threshold=75 --cfg separate_locals --out-dir "$out/locals"
    rustc +1.95.0 "${flags[@]}" --out-dir "$out/default"
fi
