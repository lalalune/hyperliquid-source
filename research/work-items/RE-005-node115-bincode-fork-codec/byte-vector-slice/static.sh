#!/bin/bash
set -eu
b=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
sha256sum "$b"
rustc -V
cargo -V
objdump --version | head -1
readelf -wf "$b" | grep ' FDE .*pc=0000000005821aa0'
readelf -rW "$b" | grep -E '^00000000064df(498|508|598)'
for range in 5821b1c:5821b7a 5821c2b:5821c55 5821d4b:5821db9; do
    objdump -wd -Mintel --start-address=0x"${range%:*}" --stop-address=0x"${range#*:}" "$b"
done
