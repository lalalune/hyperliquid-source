"""Check reserveRequestWeight including the unaligned optional address."""
import runpy
import struct
from pathlib import Path

here = Path(__file__).resolve().parent
d = runpy.run_path(str(here.parent / 'type-only-and-schedule/compare.py'))
elf = d['elf']
elf.packet = here.parent / 'account-vault-records'
elf.arm(66, b'reserveRequestWeight', 0x2918750)
i, = elf.code(0x291888e, 0x2918894)
slot = i.address + i.size + i.operands[0].mem.disp
print('relative', hex(slot), hex(elf.image.relative[slot]))
assert elf.image.relative[slot] == 0x2eabb50
d['trace']([66], [0x2918750, 0x26100c0, 0x2eabb50])


def cases():
    for flags in range(32):
        weight = d['delayed'].NUMBERS[(flags // 2) % 10]
        head = struct.pack('<QQ', 200, weight)
        address = bytes((flags * 13 + j) % 256 for j in range(20))
        for tail in (b'\0', b'\1'+address):
            yield head+tail, b'', flags, [head+bytes([bad])+address for bad in (2, 255)]


d['compare'](cases())
