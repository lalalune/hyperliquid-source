"""Read the callback call sites and error descriptors from the pinned ELF."""
from pathlib import Path
import sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

image = Path("artifacts/node/115/hl-node").read_bytes()
decoder = Cs(CS_ARCH_X86, CS_MODE_64)
assert image[0x454f90:0x454fa0] == b'\xff'*14 + bytes(2)
types = {0x3896ec0: (0x79ef30, 8), 0x3897020: (0x79f038, 16), 0x3897200: (0x79ffb0, 8)}
count = 0
for row in Path(sys.argv[1]).read_text().splitlines():
    if not row.startswith('08'):
        continue
    key, _, _, start, stop = row.split()
    va = int(start, 16)
    for op in decoder.disasm(image[va-4096:int(stop,16)-4096], va):
        if op.mnemonic != 'call' or not op.op_str.startswith('0x'):
            continue
        dest = int(op.op_str, 16)
        if dest in types:
            addr, size = types[dest]
            print(key, hex(op.address), op.bytes.hex(), op.op_str, hex(addr),
                  image[addr:addr+size].decode('ascii'))
            count += 1
assert count == 12
