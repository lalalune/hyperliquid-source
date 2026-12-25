"""RE-005. Compare the last dispatch slot with both delayed writers."""
from pathlib import Path
import runpy
import struct

here = Path(__file__).resolve().parent
d = runpy.run_path(str(here.parent / 'type-only-and-schedule/compare.py'))
elf = d['elf']
elf.packet = here.parent / 'account-vault-records'
elf.arm(91, b'cDeposit2', 0x29aa730)
d['trace']([91], [0x29aa730])
for va, target in [(0x2755900, 0x2bce570), (0x2755c50, 0x2bcbbf0)]:
    ins = elf.code(va, elf.extents[va])
    j, = [n for n, i in enumerate(ins) if i.mnemonic == 'call' and i.op_str == hex(target)]
    for i in ins[j-6:j+1]:
        elf.show(i)


def cases():
    for j, wei in enumerate(d['delayed'].NUMBERS):
        for mode in range(4):
            flags = (j % 8)*4 + mode
            bad = [struct.pack('<QQ', t, wei) for t in (0x1e1, 0xe2)]
            yield struct.pack('<QQ', 0xe1, wei), b'', flags, bad


d['compare'](cases())
