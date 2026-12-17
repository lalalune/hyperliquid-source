#!/bin/bash
set -eu
b=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
sha256sum "$b"
rustc -V
cargo -V
objdump --version | head -1
readelf -wf "$b" | grep -E ' FDE .*pc=000000000(5821430|58214b0|5968840|4e182e0|5821340)'
readelf -rW "$b" | grep '^00000000064df508'
for range in 5821430:58214a3 58214b0:582153d 4e182e0:4e18353 5968840:5968980; do
    objdump -wd -Mintel --start-address=0x"${range%:*}" --stop-address=0x"${range#*:}" "$b"
done
