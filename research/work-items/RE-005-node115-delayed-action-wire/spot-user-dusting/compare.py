"""RE-005 static differential for the externally tagged spotUser child."""
from pathlib import Path
import runpy
import struct

here = Path(__file__).resolve().parent
ctx = runpy.run_path(str(here.parent / 'type-only-and-schedule/compare.py'))
elf = ctx['elf']
elf.packet = here.parent / 'account-vault-records'
ctx['trace']([28], [0x2bdced0, 0x26125a0])
for va, target in [(0x2755900, 0x2bce570), (0x2755c50, 0x2bcbbf0)]:
    ins = elf.code(va, elf.extents[va])
    j, = [n for n, i in enumerate(ins) if i.mnemonic == 'call' and i.op_str == hex(target)]
    for i in ins[j-6:j+1]:
        elf.show(i)
for address, name in [(0x60cb22, b'toggleSpotDusting'), (0x60cb1c, b'optOut')]:
    assert elf.binary[address:address+len(name)] == name
    print(hex(address), name)


def cases():
    tag = struct.pack('<Q', 0xa2)
    for flags in range(32):
        for bit in (0, 1):
            yield tag + bytes([bit]), b'', flags, [tag + bytes([v]) for v in (2, 255)]


ctx['compare'](cases())
