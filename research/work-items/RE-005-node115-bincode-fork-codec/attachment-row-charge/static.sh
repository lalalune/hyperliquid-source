#!/bin/bash
set -eu
b=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
sha256sum "$b" src/bincode-fork/Cargo.lock
rustc -Vv
cargo -V
objdump --version | head -1
readelf -wf "$b" |grep -E ' FDE .*pc=000000000(4fbad90|4e04e90|5824840|5824b60|5821430|5821250)'
readelf -rW "$b" |grep '^00000000064df508'
for range in 4fbaec1:4fbaede 4e04e90:4e04fb8 5824840:5824b5b 5824b60:5824c59 5821430:58214a3 5821250:5821335; do
 objdump -wd -Mintel --start-address=0x"${range%:*}" --stop-address=0x"${range#*:}" "$b"
done
