#!/bin/bash
set -eu
b=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
sha256sum "$b" src/bincode-fork/Cargo.lock
rustc -Vv
cargo -V
objdump --version | head -1
readelf -wf "$b" | grep -E ' FDE .*pc=000000000(5821340|5822700|5822710|5968840|58214b0)'
readelf -rW "$b" | grep -E '^00000000064e7f(78|80)'
for range in 5821340:5821425 5822700:582270e 5822710:582284c 5968840:5968980 58214b0:582153d; do
 objdump -wd -Mintel --start-address=0x"${range%:*}" --stop-address=0x"${range#*:}" "$b"
done
readelf -SW "$b" |grep ' .rodata '
python3 - <<'PY'
import struct
with open('artifacts/node/115/hl-node','rb') as f:
 for base,expected in [(0x935bec,[0x58213a6,0x58213be,0x58213b2,0x58213f5]),
                       (0x935c34,[0x5822777,0x5822791,0x5822784,0x582281c])]:
    f.seek(base)
    raw=f.read(16)
    targets=[base+x for x in struct.unpack('<4i',raw)]
    print(hex(base),raw.hex(),list(map(hex,targets)))
    assert targets==expected
PY
