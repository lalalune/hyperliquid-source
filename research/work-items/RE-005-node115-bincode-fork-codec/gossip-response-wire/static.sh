#!/bin/bash
set -eu
b=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
sha256sum "$b" src/bincode-fork/{Cargo.lock,src/de.rs,tests/response_wire.rs}
rustc -Vv
cargo -V
objdump --version|head -1
readelf -wf "$b"|grep -E ' FDE .*pc=000000000(5aac7c0|5aabd20|4de6210|58251a0|5aaa460|5821340)'
objdump -wd -Mintel --start-address=0x5aac7c0 --stop-address=0x5aacc22 "$b"
for pair in 917481:9174b5 9173df:917411 93a9f1:93a9f7 4553c0:4553d0 456bb0:456bc0 93c571:93c582 451270:451280; do
 objdump -s --start-address=0x${pair%:*} --stop-address=0x${pair#*:} "$b" | sed 's/ *$//'
done
for pair in 5aabd20:5aabf7a 4de6210:4de6467 58251a0:58253e2 5aaa460:5aaa628; do
 objdump -wd -Mintel --start-address=0x${pair%:*} --stop-address=0x${pair#*:} "$b"
done
