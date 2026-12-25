#!/bin/bash
set -eu
b=artifacts/node/115/hl-node
sha256sum "$b"
rustc -V
cargo -V
python3 --version
objdump --version | head -1
python3 -B "$(dirname "$0")/replay.py"
readelf -rW "$b" | grep '00000000064e8d08 '
for r in 3c3c552:3c3c591 3c3c961:3c3c980 422e3dd:422e3eb 3c35ddd:3c35deb; do
    objdump -Mintel -d --start-address="0x${r%:*}" --stop-address="0x${r#*:}" "$b" |
        sed -n -E '/^ [0-9a-f]+:/ { s/ <.*//; s/[[:space:]]+$//; p; }'
done
