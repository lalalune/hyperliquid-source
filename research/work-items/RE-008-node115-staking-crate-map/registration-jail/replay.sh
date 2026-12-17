#!/bin/bash
set -euo pipefail
elf=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $elf" | sha256sum -c -
sha256sum "$elf"
rustc -V
cargo -V
objdump --version | head -1
readelf -wf "$elf" | grep -E 'pc=0+(2c77640|2cd8480|4225b80|3c35a10|3c377b0|3c3d480|3c3a700)\.\.'
readelf -rW "$elf" | grep -E '^0+(64e7f10|64e5be8|64e7f00) '
dump() {
    objdump -Mintel -dw --start-address=0x$1 --stop-address=0x$2 "$elf" | sed -nE '/^ [0-9a-f]+:/ { s/ <.*//; s/[[:space:]]+$//; p; }'
}
dump 2c779e4 2c77a49
dump 2cd8480 2cd84bb
dump 2cd8554 2cd85a2
dump 3c3d480 3c3d4e3
dump 3c3d5ce 3c3d5e4
dump 3c3d83f 3c3d974
dump 3c3d9aa 3c3da0c
dump 3c3ed5e 3c3ed97
dump 3c3edfe 3c3ee63
dump 3c3f06e 3c3f076
dump 3c3ef65 3c3efa2
dump 3c3f014 3c3f050
dump 3c3e780 3c3e794
dump 3c35db3 3c35e0a
dump 3c35ef0 3c35f76
cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml --test registration_jail
