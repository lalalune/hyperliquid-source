#!/bin/bash
set -eu
d=$(dirname "$0")
b=artifacts/node/115/hl-node
sha256sum "$b"
python3 --version
rustc -V
cargo -V
objdump --version | head -1
python3 -B "$d/replay.py"
readelf -rW "$b" | grep '00000000064e7f00 '
for range in 3c3c961:3c3c980 3c35a21:3c35a49 3c35a65:3c35a71 3c35db3:3c35df9 3c35f54:3c35f63 3c35fc0:3c35fdb 3c377c7:3c377e5; do
    objdump -Mintel -d --start-address="0x${range%:*}" --stop-address="0x${range#*:}" "$b" |
        sed -n -E '/^ [0-9a-f]+:/ { s/ <.*//; s/[[:space:]]+$//; p; }'
done
