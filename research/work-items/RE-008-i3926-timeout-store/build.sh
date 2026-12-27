#!/usr/bin/env bash
set -euo pipefail
out=$(realpath "$1")
packet=$(realpath "$(dirname "$0")")
previous=research/work-items/RE-008-node115-consensus-identity-batch
# Use the existing Rust definitions for the message, certificate and error.
# The map implementation is the repository's hybrid ring and tree.
{
    echo 'mod l1_map;'
    echo 'pub use l1_map::*;'
    sed -n '6,7p;15,69p;94,100p;126,134p' "${previous}-23/source/rules.rs"
} >"$out/rules.rs"
cp src/node115-base/src/l1_map.rs "$out/"
cp "$packet"/{node,cases}.rs "$out/"
sed -n '3,42p' "${previous}-22/source/node.rs" >"$out/main.rs"
echo 'fn main() { node::retain(); }' >>"$out/main.rs"
cd "$out"
flags=(+1.95.0 -O --target=x86_64-unknown-linux-gnu -Coverflow-checks=yes -Cembed-bitcode=yes)
rustc "${flags[@]}" --edition=2024 --crate-type=rlib -Ccodegen-units=1 rules.rs
flags+=(--edition=2021 --extern rules=librules.rlib)
rustc "${flags[@]}" --crate-type=rlib -Ccodegen-units=16 node.rs
rustc "${flags[@]}" -Ccodegen-units=1 --extern node=libnode.rlib -Ldependency=. -Csave-temps -Clinker=true -Clto=thin main.rs
# Only the synthetic tests use a real link and execute.
rustc "${flags[@]}" --test node.rs -o cases
./cases --nocapture
