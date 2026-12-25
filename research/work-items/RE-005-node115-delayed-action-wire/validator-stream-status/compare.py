"""Compare adjacent validator actions with distinct second-field layouts."""
from pathlib import Path
import runpy
import struct

here = Path(__file__).resolve().parent
d = runpy.run_path(str(here.parent / 'type-only-and-schedule/compare.py'))
elf = d['elf']
elf.packet = here.parent / 'account-vault-records'
elf.arm(22, b'validatorL1Stream', 0x2916b10)
elf.arm(23, b'validatorL1Status', 0x2bc9200)
d['trace']([22, 23], [0x2916b10, 0x2bc9200])
for va, target in [(0x2755900, 0x2bce570), (0x2755c50, 0x2bcbbf0)]:
    ins = elf.code(va, elf.extents[va])
    j, = [n for n, i in enumerate(ins) if i.mnemonic == 'call' and i.op_str == hex(target)]
    for i in ins[j-6:j+1]:
        elf.show(i)


def cases():
    base = d['signing'].STR
    for flags in range(32):
        n = [0, 1, 30, 31, 32, 33, 254, 255, 256, 257, 7, 13, 16, 29, 100, 200][flags//2]
        pool = b'pad' + b'7'*n
        head = struct.pack('<QQ', 0x9c, n+7)
        corrupt = [head + struct.pack('<QQ', ptr, size) for ptr, size in
                   [(base-1, 1), (base+3, n+1), (2**64-1, 2), (base, 2**32)]]
        yield head + struct.pack('<QQ', base+3, n), pool, flags, corrupt
        address = bytes((i*13+flags) % 256 for i in range(20))
        tag = struct.pack('<Q', 0x9d)
        bad = [tag + bytes([v]) + address for v in (2, 255)]
        yield tag + b'\0', b'', flags, bad
        yield tag + b'\1' + address, b'', flags, bad


d['compare'](cases())
