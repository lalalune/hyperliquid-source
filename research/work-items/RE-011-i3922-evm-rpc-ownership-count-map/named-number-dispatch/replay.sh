#!/bin/bash
set -eu
d=research/work-items/RE-011-i3922-evm-rpc-ownership-count-map
node=artifacts/node/115/hl-node
rustc -V
python3 -V
objdump --version | head -1
sha256sum "$node" src/evm-rpc/Cargo.lock
python3 -B "$d/replay.py" --check
for start in 0x1f92420 0x1e94480; do
    objdump -d -Mintel --start-address=$start --stop-address=$((start+0x1b0)) "$node" |
        grep -E '0x626d756e|0x7265|0x6$|1d75560 |26e9e00 |1db9350 |jne .*1(e94764|f92704)'
done
