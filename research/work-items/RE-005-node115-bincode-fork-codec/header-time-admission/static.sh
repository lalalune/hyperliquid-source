#!/bin/bash
set -eu
b=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
sha256sum "$b" src/bincode-fork/Cargo.lock
rustc -Vv
cargo -V
objdump --version | head -1
readelf -wf "$b" |grep -E ' FDE .*pc=000000000(59d5ea0|581fec0|5824340|4e182e0|4ece880|5659e00|5821150|1628f50|1689590|1688a20)'
readelf -Wr "$b"|grep -E '^0+(64dfff0|64e0bc8|64e0270|64df6e8) '
for range in 59d5ea0:59d5f85 581fec0:581ff4d 5824340:582456b 4e182e0:4e18353 4ece880:4eceac3 1689590:16896a6 1688a20:1688b1b; do
 objdump -wd -Mintel --start-address=0x"${range%:*}" --stop-address=0x"${range#*:}" "$b"
done
xxd -s0x448063 -l30 "$b"
xxd -s0x46ea12 -l20 "$b"
