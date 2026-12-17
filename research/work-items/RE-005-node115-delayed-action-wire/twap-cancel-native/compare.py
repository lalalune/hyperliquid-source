"""Exercise the two delayed callers with disjoint TWAP identifier and asset widths."""
from pathlib import Path
import runpy
import struct

here = Path(__file__).resolve().parent
d = runpy.run_path(str(here.parent / 'type-only-and-schedule/compare.py'))
elf = d['elf']
elf.packet = here.parent / 'account-vault-records'
elf.arm(35, b'twapCancel', 0x29ab270)
d['trace']([35], [0x29ab270])
for start, target in [(0x2755900, 0x2bce570), (0x2755c50, 0x2bcbbf0)]:
    ins = elf.code(start, elf.extents[start])
    j, = [n for n, i in enumerate(ins) if i.mnemonic == 'call' and i.op_str == hex(target)]
    for i in ins[j-6:j+1]:
        elf.show(i)


def cases():
    values = d['delayed'].NUMBERS
    for i, asset in enumerate(values[:8]):
        for j, ident in enumerate(values):
            for mode in range(2):
                flags = ((10*i+j) % 16)*2 + mode
                record = struct.pack('<QQI', 0xa9, ident, asset)
                yield record, b'', flags, [struct.pack('<Q', 0x1a9)+record[8:]]


d['compare'](cases())
