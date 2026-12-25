#!/bin/bash
set -eu
b=artifacts/node/115/hl-node
sha256sum "$b"
rustc -V
cargo -V
python3 --version
objdump --version | head -1
python3 -B "$(dirname "$0")/replay.py"
readelf -rW "$b" | grep -E '00000000064e(7738|7740|8d08) '
for r in 2b70991:2b709db 2b70a20:2b70a27 3c3b2d7:3c3b308 3be6f57:3be6f91 3be713a:3be714d 3c3c552:3c3c58b; do
    objdump -Mintel -d --start-address="0x${r%:*}" --stop-address="0x${r#*:}" "$b" |
        sed -n -E '/^ [0-9a-f]+:/ { s/ <.*//; s/[[:space:]]+$//; p; }'
done
