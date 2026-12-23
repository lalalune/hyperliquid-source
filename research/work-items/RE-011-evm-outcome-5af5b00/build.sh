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
sed 's/pub struct All {/pub struct All { pub outcomes: Vec<ReadPrecompileResult>, /
     s@serde_json::to_vec(m).unwrap()@let mut v=Vec::new(); serde_json::to_writer(JsonBuffer(\&mut v),m).unwrap();v@' \
     "$1/src/src/main.rs" > "$out/main.rs"
cat "$here/outcome.rs" >> "$out/main.rs"
if [[ ${3:-} = renamed ]]; then
    sed -i 's/    UnexpectedError,/    UnexpectedErroX,/' "$out/main.rs"
fi
common=(--edition=2021 --crate-name evm_ser -Copt-level=3 -Coverflow-checks=y
        -Ccodegen-units=3 -Clto=thin -Csymbol-mangling-version=v0 -Ldependency="$d" "${args[@]}")
rustc +1.95.0 --crate-type=bin --emit=obj "${common[@]}" "$out/main.rs" --out-dir "$out"
if [[ ${3:-} = test ]]; then
    cat "$here/checks.rs" >> "$out/main.rs"
    rustc +1.95.0 --test "${common[@]}" "$out/main.rs" -o "$out/tests"
    "$out/tests" outcome_ --test-threads=1
fi
