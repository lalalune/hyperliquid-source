"""Native string descriptors through direct, owned and borrowed action writers."""
from pathlib import Path
import runpy
import struct

here = Path(__file__).resolve().parent
d = runpy.run_path(str(here.parent / 'type-only-and-schedule/compare.py'))
elf = d['elf']
elf.packet = here
base = d['signing'].STR
assert base == 0x600000100
arms = {6: 0x2914380, 15: 0x290d680, 19: 0x240a570, 26: 0x2408530}
d['trace'](arms, list(arms.values()))
for index, expected in arms.items():
    table = 0x6095dc
    at = table + 4*index
    start = table + int.from_bytes(elf.binary[at:at+4], 'little', signed=True)
    call = elf.code(start, start+106)[-1]
    assert call.mnemonic == 'call' and call.operands[0].imm == expected


def cases():
    for flags in range(32):
        n = [0, 1, 2, 30, 31, 32, 33, 254, 255, 256, 257][flags//2 % 11]
        pool = b'pad' + bytes(i % 127 for i in range(n))
        for index in arms:
            head = struct.pack('<QQ', index+134, n+7)
            bad = [head + struct.pack('<QQ', p, size) for p, size in
                   [(base-1, 1), (base+len(pool), 1), (2**64-1, 2), (base, 2**32)]]
            yield head + struct.pack('<QQ', base+3, n), pool, flags, bad


d['compare'](cases())
