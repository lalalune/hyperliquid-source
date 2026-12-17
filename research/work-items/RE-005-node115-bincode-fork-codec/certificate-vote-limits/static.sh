#!/bin/bash
set -eu
b=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
sha256sum "$b" src/bincode-fork/Cargo.lock
rustc -Vv
cargo -V
objdump --version | head -1
readelf -wf "$b" |grep -E ' FDE .*pc=000000000(5968d20|5968f10|4de6470|5825e60|58258f0|5820e50|5820c70|542efe0|542c290|5821430)'
for range in 5968d20:5968f0e 5968f10:5969286 4de6470:4de6635 5825e60:582610f 58258f0:5825ba5 5820e50:582101f 5820c70:5820e45 542efe0:542f1c2 542c290:542c4f9 5821430:58214a3; do
 objdump -wd -Mintel --start-address=0x"${range%:*}" --stop-address=0x"${range#*:}" "$b"
done
