#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
p=$(dirname "$0")
node=artifacts/node/115/hl-node
digest=a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
echo "RE-011 #3922 Linux x86-64 #115 $digest"
echo "$digest  $node" | sha256sum -c -
rustc --version
cargo --version
objdump --version | head -1
grep -E '^0x(16e5ba0|175d250|15027d0)[[:space:]]' work/index/node-115-fde.tsv
readelf -rW "$node" | grep -E '^0+64e(0990|0008|0a10|0b18|22b0) '
w=$(mktemp -d work/limiter-reload.XXXXXX)
disassemble() {
    objdump -dw -Mintel --start-address="$1" --stop-address="$2" "$node"
}
disassemble 0x175d250 0x175d4f2 | grep -E '^ 175d(26a|26f|271|2fc|371|3de|3e2|3e6|3fa|47f):'
disassemble 0x16e5ba0 0x16e5e20 > "$w/helper"
# Keep the decision paths, omitting formatting setup and unwind blocks.
sed -n '/^ 16e5ba0:/,/^ 16e5c82:/p; /^ 16e5cc6:/p; /^ 16e5d06:/,/^ 16e5d91:/p; /^ 16e5dce:/p' "$w/helper"
check_branches() {
    grep -Eq '^ 16e5c46:.*jbe +16e5d23 ' "$1" &&
    grep -Eq '^ 16e5c74:.*je +16e5d39 ' "$1" &&
    grep -Eq '^ 16e5d1f:.*mov +QWORD PTR \[rbx\+0x50\],r15' "$1"
}
check_branches "$w/helper"
for edit in '16e5c46:s/jbe/jb/' '16e5c74:s/je/jne/' '16e5d1f:s/0x50/0x58/'; do
    sed "/^ ${edit%%:*}:/${edit#*:}" "$w/helper" > "$w/mutant"
    if check_branches "$w/mutant"; then exit 1; fi
    echo "Disassembly mutation rejected $edit"
done
for crate in node115-base evm-rpc; do
    cargo build --manifest-path "src/$crate/Cargo.toml" --locked --offline --target-dir "$w"
done
rustc --edition 2021 "$p/probe.rs" -L "dependency=$w/debug/deps" \
    --extern "evm_rpc=$w/debug/libevm_rpc.rlib" \
    --extern "node115_base=$w/debug/libnode115_base.rlib" -o "$w/probe"
(cd "$w" && ./probe)
