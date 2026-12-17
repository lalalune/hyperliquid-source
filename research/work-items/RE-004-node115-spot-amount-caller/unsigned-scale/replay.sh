#!/bin/bash
set -eo pipefail
d=$(dirname "$0")
b=artifacts/node/115/hl-node
readelf -v | head -1
readelf -WS "$b" | grep -E ' \.rodata | \.text '
readelf -wf "$b" | grep -E 'pc=000000000(22e5090|2d36860)\.\.'
objdump -w -Mintel -d --start-address=0x2d36a84 --stop-address=0x2d36a9c "$b"
sha256sum src/node115-spot-scalar-conversions/{src/lib.rs,Cargo.lock}
bash "$d/build.sh"
cargo test --locked --offline --manifest-path src/node115-spot-scalar-conversions/Cargo.toml | sed '$d'
