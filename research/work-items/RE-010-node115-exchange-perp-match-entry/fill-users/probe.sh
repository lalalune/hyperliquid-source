#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
node=artifacts/node/115/hl-node
digest=a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
echo "RE-010 #3919 exchange Linux x86-64 node #115 $digest"
echo "$digest  $node" | sha256sum -c -
objdump --version | sed -n '1p'
readelf --version | sed -n '1p'
readelf -rW "$node" | grep -E '^0*(64dfb50|64e4ea8) '
window() {
    objdump -dw -M intel --start-address="$1" --stop-address="$2" "$node"
}
window 0x23ed1d7 0x23ed2d7
body=$(window 0x22f6d50 0x22f71d2)
echo "$body"
window 0x26dc5fc 0x26dc65d
check_pair() {
    local line
    for line in '22f6d6a: 83 3e 01' '22f6d8b: 4c 01 f0' '22f6efa: e8 91 56 3e 00' \
        '22f6f16: 41 83 bc 24 20 01 00 00 01' '22f6f3d: 49 f7 de' \
        '22f6f43: 4c 01 f0' '22f70af: e8 dc 54 3e 00' '22f7129: c3'; do
        grep -Fq "$line" <<<"$1" || return 1
    done
}
rows=$(tr '\t' ' ' <<<"$body")
check_pair "$rows"
echo 'PASS paired tags, additions, ask negation, call sites and return opcodes'
if check_pair "${rows/22f6f3d: 49 f7 de/22f6f3d: 49 f7 d6}"; then
    echo 'unexpected acceptance of altered ask opcode' >&2
    exit 1
fi
echo 'PASS rejected NEG to NOT mutation in extracted opcode text'
