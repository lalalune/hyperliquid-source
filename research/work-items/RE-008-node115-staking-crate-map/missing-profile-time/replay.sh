#!/bin/bash
set -euo pipefail
elf=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $elf" | sha256sum -c -
sha256sum "$elf"
rustc -V
cargo -V
objdump --version | head -1
dump() {
    objdump -Mintel -dw --start-address=0x$1 --stop-address=0x$2 "$elf" | sed -nE '/^ [0-9a-f]+:/ { s/ <.*//; s/[[:space:]]+$//; p; }'
}
readelf -wf "$elf" | grep -E 'pc=0+(3c3d480|3ceaf10)\.\.'
dump 3c3e900 3c3e989
dump 3c3eb24 3c3eb77
dump 3c3ec32 3c3ec67
dump 3c3f058 3c3f08c
dump 3ceaf10 3ceb038
cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml | sed '$ { /^$/d; }'
