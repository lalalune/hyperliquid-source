#!/bin/bash
set -eo pipefail
b=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
readelf -wf "$b" | grep -E 'pc=0*(3c1a510|4553fd0|4549b40|55f43a0)'
readelf -Wr "$b" | grep -E '00000000064(df[b]50|e7e90) '
dump() {
    objdump -d -Mintel -w --start-address="$1" --stop-address="$2" "$b" |
        sed -En 's/ <.*//; /^ [[:xdigit:]]+:/p'
}
dump 0x55f4471 0x55f4486
dump 0x3c1a510 0x3c1ae41 | grep -E '^ 3c1a(52[16]|59b|5e.|5f.|60.|61.|69.|6a.|75.|76.|8e.|8f.|90.|9[d-f].|a[01].|b[4-7].|bb.|d[578].)'
dump 0x4553fd0 0x455419b | grep -E '0x14|call'
dump 0x4549b40 0x4549c3e | grep -E 'r15,rdi|^ 4549c[01].'
