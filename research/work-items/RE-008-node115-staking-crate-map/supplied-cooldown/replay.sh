#!/bin/bash
set -euo pipefail
elf=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $elf" | sha256sum -c -
sha256sum "$elf"
rustc -V
cargo -V
objdump --version | head -1
readelf -wf "$elf" | grep -E 'pc=0+(2c77640|3c3d480|3c3a700|469b540)\.\.'
readelf -rW "$elf" | grep -E '^0+(64e7f10|64e7e88|64e7f00) '
dump() {
    objdump -Mintel -dw --start-address=0x$1 --stop-address=0x$2 "$elf" | sed -nE '/^ [0-9a-f]+:/ { s/ <.*//; s/[[:space:]]+$//; p; }'
}
dump 2c77a3c 2c77a49
dump 3c3d4e3 3c3d578
dump 3c3e79f 3c3e899
dump 3c3e900 3c3ea53
dump 3c3eb24 3c3ec67
dump 3c3f050 3c3f08c
cargo test --locked --offline --manifest-path src/node115-staking/Cargo.toml --test supplied_cooldown
