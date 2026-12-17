#!/bin/bash
set -eu
b=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
sha256sum "$b" src/bincode-fork/Cargo.lock
rustc -Vv
cargo -V
objdump --version | head -1
readelf -wf "$b"|grep -E ' FDE .*pc=000000000(4fb7760|4fbb010|4fbad90|5821020|59d5ea0|5968d20)'
for range in 4fbad90:4fbadb2 4fb7760:4fb7b56 4fbb010:4fbb2f7; do
 objdump -wd -Mintel --start-address=0x"${range%:*}" --stop-address=0x"${range#*:}" "$b"
done
xxd -s0x917411 -l64 "$b"
xxd -s0x451270 -l16 "$b"
