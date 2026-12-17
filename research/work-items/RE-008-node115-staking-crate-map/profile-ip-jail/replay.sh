#!/bin/bash
set -euo pipefail
elf=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $elf" | sha256sum -c -
sha256sum "$elf"
rustc -V
cargo -V
objdump --version | head -1
readelf -wf "$elf" | grep -E 'pc=0+(3c35a10|3c377b0|3c3d480|3c3a700)\.\.'
readelf -rW "$elf" | grep -E '^0+(64e7f10|64e5be8|64e7f00) '
dump() {
    objdump -Mintel -dw --start-address=0x$1 --stop-address=0x$2 "$elf" | sed -nE '/^ [0-9a-f]+:/ { s/ <.*//; s/[[:space:]]+$//; p; }'
}
dump 3c3d4e3 3c3d54c
dump 3c3e794 3c3e7b5
dump 3c3e85d 3c3ea4e
dump 3c3ec32 3c3ec67
dump 3c35a10 3c35a65
dump 3c377b0 3c37809
dump 3c35b0d 3c35b52
dump 3c35cca 3c35e0a
dump 3c35ef0 3c35f76
cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml --test profile_ip_jail
