#!/usr/bin/env bash
# Input is a completed mp-a or mp-b build from the MessagePack record packet.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
d=$1/target/release/deps
out=$2
mkdir "$out"
args=()
for name in serde rmp rmp_serde serde_json alloy_primitives tikv_jemallocator; do
    libs=("$d"/lib"$name"-*.rlib)
    test "${#libs[@]}" = 1
    args+=(--extern "$name=${libs[0]}")
done
cp -R "$1/src/l/src" "$out/src"
sed -i 's/pub use evm_ser_wire::\*;/pub use crate::evm_ser_wire::*;/' "$out/src/evm.rs"
sed '/^mod quantity {/,/^}/s/inline(never)/inline(always)/
    /^mod optional {/,/^}/s/#\[inline(never)\]//
    /use alloy_primitives::TxKind;/d
    /^pub struct PayloadPair {/a\    pub output_data: Bytes, pub more_data: Bytes,
' "$1/src/w/src/lib.rs" > "$out/src/evm_ser_wire.rs"
sed -n '/^pub enum TxKind/,$p' research/work-items/RE-011-evm-wire-json-5b61290/quantities.rs |
    sed '/^    fn serialize/i\    #[inline(always)]' >> "$out/src/evm_ser_wire.rs"
if [[ ${3:-} = renamed ]]; then
    sed -i '/^pub struct Tx\(Legacy\|Eip2930\)Wire {/,/^}/s/rename = "gas"/rename = "gaX"/' "$out/src/evm_ser_wire.rs"
fi
cat >> "$out/src/lib.rs" <<'RS'
mod evm_ser_wire;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() { exercise(); }
RS
rustc +1.95.0 --edition=2021 --crate-type=bin --crate-name evm_ser --emit=obj \
    -Copt-level=3 -Coverflow-checks=y -Ccodegen-units=16 -Clto=thin \
    -Csymbol-mangling-version=v0 -Ldependency="$d" "${args[@]}" \
    "$out/src/lib.rs" --out-dir "$out"
