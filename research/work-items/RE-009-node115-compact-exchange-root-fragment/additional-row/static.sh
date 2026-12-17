#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
echo "RE-009 #3923 bash $0"
b=artifacts/node/115/hl-node
sha=a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
echo "$sha"
echo "$sha  $b" | sha256sum -c -
objdump --version | sed -n '1p'
readelf --version | sed -n '1p'
readelf -lW "$b" | grep LOAD
readelf -rW "$b" | grep -E '^0+(64a84c[08]|64df(480|4f8|500|510|518|530|538|550|560)) '
# Preserve every byte and operand. Omit unrelated nearest-symbol labels.
span() {
    objdump -d -Mintel --insn-width=16 --start-address=0x$1 --stop-address=0x$2 "$b" |
        sed -En '/^ [0-9a-f]+:/ {s/ <.*//; s/[[:space:]]+/ /g; s/^ //; p;}'
}
span 54811ae 54811c7
span 56774cd 567751c
span 5677539 567755d
span 4e34cf1 4e34d15
span 4e34f66 4e34f75
span 4e35155 4e35176
span 4e35216 4e3521d
span 4e352fd 4e3535f
span 544267f 544269d
span 5442a1e 5442a55
span 5442f0f 5442f67
span 5443533 54435c4
span 4d3e540 4d3e58d
span 4d3f3a0 4d3f4b0
span 5106a40 5106a8d
span 5106a90 5106b34
span 57ba3e0 57ba3e6
span 4d3f7f0 4d3f7fc
span 14197ef 1419802
span 141989b 14198ac
span 141a13f 141a152
span 141a1eb 141a1fc
span 14199b0 14199f0
span 141a264 141a2ee
span 141a392 141a409
