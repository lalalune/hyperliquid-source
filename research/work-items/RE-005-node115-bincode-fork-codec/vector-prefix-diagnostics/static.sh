#!/bin/bash
set -eu
b=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
sha256sum "$b"
rustc -V
cargo -V
objdump --version | head -1
readelf -wf "$b" | grep -E ' FDE .*pc=000000000582(1250|1aa0|25c0|2700|4570)'
readelf -rW "$b" | grep -E '^00000000064e(6c38|7f78)'
dump() {
    objdump -w -d -Mintel --start-address=0x"$1" --stop-address=0x"$2" "$b"
}
dump 5821b1c 5821b7a
dump 5821c0a 5821c41
dump 5824570 58245f9
dump 5821250 5821335
dump 58225c0 58226fc
dump 5822700 582270e
objdump -h "$b" | grep ' .rodata '
python3 - "$b" <<'PY'
import struct, sys
with open(sys.argv[1], 'rb') as f:
    for base, fe in [(0x935bdc, 0x5821305), (0x935c24, 0x58226cc)]:
        f.seek(base)
        data = f.read(16)
        targets = [base+x for x in struct.unpack('<4i', data)]
        print(hex(base), data.hex(), *map(hex, targets))
        assert targets[3] == fe
PY
