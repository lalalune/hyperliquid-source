#!/bin/bash
set -eu
b=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
sha256sum "$b" src/bincode-fork/{Cargo.lock,src/de.rs,tests/result_wire.rs}
rustc -Vv
cargo -V
objdump --version|head -1
readelf -wf "$b"|grep -E ' FDE .*pc=000000000(5aac7c0|5821150|5821250|5824f20|5ab7f10)'
objdump -wd -Mintel --start-address=0x5aac7c0 --stop-address=0x5aacc22 "$b"
for pair in 939f28:939f44 93c428:93c4c4 93c560:93c582 450660:450670 451730:451740 451270:451280 451c60:451c70; do
 objdump -s --start-address=0x${pair%:*} --stop-address=0x${pair#*:} "$b" | sed 's/ *$//'
done
