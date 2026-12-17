#!/bin/bash
set -eu
b=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
sha256sum "$b" src/bincode-fork/Cargo.lock
rustc -Vv
cargo -V
objdump --version | head -1
readelf -wf "$b"|grep -E ' FDE .*pc=000000000(5824f20|5ab7f10|4fbad90|5824840|4e04e90|5824b60|4fb7760)'
for range in 5aac96c:5aac986 5824f20:5825192 5ab7f10:5ab7f5a 4fbad90:4fbb008 5824840:5824b5b 4e04e90:4e04fb8 5824b60:5824c59; do
 objdump -wd -Mintel --start-address=0x"${range%:*}" --stop-address=0x"${range#*:}" "$b"
done
