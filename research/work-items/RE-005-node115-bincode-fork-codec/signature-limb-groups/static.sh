#!/bin/bash
set -eu
b=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
sha256sum "$b" src/bincode-fork/Cargo.lock
rustc -Vv
cargo -V
objdump --version | head -1
readelf -wf "$b" |grep -E ' FDE .*pc=000000000(4fbad90|4fb7760|5821020|5821540|5821250)'
for range in 4fbad90:4fbadba 4fb7760:4fb7841 5821020:5821143 5821540:582171f 5821250:5821335; do
 objdump -wd -Mintel --start-address=0x"${range%:*}" --stop-address=0x"${range#*:}" "$b"
done
