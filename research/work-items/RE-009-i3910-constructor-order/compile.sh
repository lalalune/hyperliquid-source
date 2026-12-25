#!/usr/bin/env bash
set -euo pipefail
d=$(realpath "$1")/release/deps
o=$(realpath "$2")
flags=(--crate-name rpc_index --edition=2024 -Copt-level=3 -Coverflow-checks=yes
       -Clto=thin -Ccodegen-units=16 -Csave-temps -L "dependency=$d")
for dep in db_router shard_router node115_db tikv_jemallocator; do
    files=("$d"/lib"$dep"-*.rlib)
    test "${#files[@]}" = 1
    flags+=(--extern "$dep=${files[0]}")
done
case_name=$3
if [[ "$case_name" == *-v0* ]]; then flags+=(-Csymbol-mangling-version=v0); fi
if [[ "$case_name" == *-metadata* ]]; then flags+=(-Cmetadata=storage); fi
if [[ "$case_name" == *-separate* ]]; then
    # A counterfactual only. The typed build does not use an unstable switch.
    export RUSTC_BOOTSTRAP=rpc_index
    flags+=(-Zunstable-options -Zmerge-functions=disabled)
    if [[ "$case_name" != *-v0* ]]; then flags+=(-Csymbol-mangling-version=legacy); fi
fi
cd "$o"
rustc +1.95.0 "${flags[@]}" typed.rs -o linked
