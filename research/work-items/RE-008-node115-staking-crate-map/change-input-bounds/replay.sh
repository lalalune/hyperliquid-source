#!/bin/bash
set -euo pipefail
elf=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $elf" | sha256sum -c -
sha256sum "$elf"
rustc -V
cargo -V
objdump --version | head -1
readelf -wf "$elf" | grep -E 'pc=0+(2c77640|3c3d480|3c3a700|469b540)\.\.'
readelf -rW "$elf" | grep -E '^0+(64e7f10|64e9650) '
dump() {
    objdump -Mintel -dw --start-address=0x$1 --stop-address=0x$2 "$elf" | sed -nE '/^ [0-9a-f]+:/ { s/ <.*//; s/[[:space:]]+$//; p; }'
}
dump 2c77a3c 2c77a49
dump 3c3d4bc 3c3d5ce
dump 3c3d71b 3c3d76e
dump 3c3dd2a 3c3dd83
dump 3c3de48 3c3de54
dump 3c3e047 3c3e085
dump 3c3e15c 3c3e1bb
dump 3c3e2de 3c3e346
dump 3c3e3e0 3c3e400
dump 3c3e79f 3c3e893
dump 3c3a877 3c3a890
dump 469b5ee 469b656
cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml --test change_input_bounds -- --test-threads=1
