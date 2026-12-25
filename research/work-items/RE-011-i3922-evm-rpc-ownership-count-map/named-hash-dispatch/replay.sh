#!/bin/bash
set -euo pipefail
p=research/work-items/RE-011-i3922-evm-rpc-ownership-count-map
n=artifacts/node/115/hl-node
rustc -V
cargo -V
objdump --version | head -1
sha256sum "$n" src/evm-rpc/Cargo.lock
python3 -B "$p/replay.py" --check
for v in 0x1ec4460 0x1e6e3c0 0x1e74760 0x1f16510; do
    objdump -d -Mintel -w --start-address=$v --stop-address=$((v+1813)) "$n" |
        sed 's/ <.*//g' | grep -E -A1 '0x68736168|0x4$|2c\]|1d75560|298e150|1db9350|mov +al,0x1$'
done
