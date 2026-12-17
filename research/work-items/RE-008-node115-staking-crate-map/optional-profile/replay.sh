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
dump 3c3d4e3 3c3d59c
dump 3c3d71b 3c3d76e
dump 3c3e047 3c3e180
dump 3c3e2de 3c3e309
dump 3c3e3be 3c3e400
dump 3c3e794 3c3e899
dump 3c3e930 3c3e9d2
cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml --test optional_profile
