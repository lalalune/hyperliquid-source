#!/usr/bin/env bash
# Input is the completed compact-2 build from RE-011-evm-wire-json-5b61290.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
d=$1/target/release/deps
out=$2
mkdir "$out"
args=()
for name in serde serde_json prims rethp hlevm ruint; do
    libs=("$d"/lib"$name"-*.rlib)
    test "${#libs[@]}" = 1
    args+=(--extern "$name=${libs[0]}")
done
sed 's/pub struct All {/pub struct All { pub outcomes: Calls<ReadPrecompileInput, ReadPrecompileResult>, /' \
     "$1/src/src/main.rs" > "$out/main.rs"
cat "$here/outcome.rs" >> "$out/main.rs"
cat "$here/pairs.rs" >> "$out/main.rs"
if [[ ${3:-} = wide ]]; then
    sed -i "/^pub struct ReadPrecompileInput {/,/^}/s/pub gas_limit: u64,/pub gas_limit: u128,/" "$out/main.rs"
fi
common=(--edition=2021 --crate-name evm_ser -Copt-level=3 -Coverflow-checks=y
        -Ccodegen-units=3 -Clto=thin -Csymbol-mangling-version=v0 -Ldependency="$d" "${args[@]}")
rustc +1.95.0 --crate-type=bin --emit=obj "${common[@]}" "$out/main.rs" --out-dir "$out"
if [[ ${3:-} = test ]]; then
    rustc +1.95.0 --test "${common[@]}" "$out/main.rs" -o "$out/tests"
    "$out/tests" pair_paths --test-threads=1
fi
