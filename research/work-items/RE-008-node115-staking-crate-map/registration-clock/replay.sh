#!/bin/bash
set -euo pipefail
elf=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $elf" | sha256sum -c -
sha256sum "$elf"
rustc -V
cargo -V
objdump --version | head -1
readelf -wf "$elf" | grep -E "pc=0+(3c3d480|3ceaf10|454a910|4555050|3d66200)\.\."
readelf -rW "$elf" | grep -E "^0+(64e7e88|64e7f10) "
dump() {
    objdump -Mintel -dw --start-address=0x$1 --stop-address=0x$2 "$elf" | sed -nE '/^ [0-9a-f]+:/ { s/ <.*//; s/[[:space:]]+$//; p; }'
}
dump 2c779e4 2c77a49
dump 3c3d480 3c3d4e3
dump 3c3d5d3 3c3d5e4
dump 3c3d83f 3c3da0c
dump 3c3ed63 3c3ed97
dump 3c3edfe 3c3ee63
dump 3ceafe5 3ceb038
dump 3c3eb24 3c3ec67
dump 3c3f050 3c3f087
dump 3673a38 3673ae7
python3 - <<'PY'
from datetime import date
word = 0xf6401a
year, ordinal = word >> 13, (word >> 4) & 511
print(year, ordinal, date(year,1,1).toordinal()+ordinal-1)
assert (year,ordinal)==(1970,1)
PY
cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml
