from pathlib import Path
import runpy
import struct

here = Path(__file__).resolve().parent
d = runpy.run_path(str(here.parent / 'type-only-and-schedule/compare.py'))
elf = d['elf']
elf.packet = here.parent / 'account-vault-records'
elf.arm(63, b'cUserModify', 0x2d3c1b0)
elf.arm(65, b'evmUserModify', 0x290a7d0)
d['trace']([63, 65], [0x2d3c1b0, 0x290a7d0])
for va, target in [(0x2755900, 0x2bce570), (0x2755c50, 0x2bcbbf0)]:
    ins = elf.code(va, elf.extents[va])
    j, = [n for n, i in enumerate(ins) if i.mnemonic == 'call' and i.op_str == hex(target)]
    for i in ins[j-6:j+1]:
        elf.show(i)


def cases():
    for flags in range(32):
        tag = struct.pack('<Q', 0xc7)
        for v in range(3):
            yield tag + bytes([v]), b'', flags, [tag + bytes([x]) for x in (3, 255)]
        nonce = d['delayed'].NUMBERS[(flags//2) % 10]
        head = struct.pack('<Q', 0xc5) + bytes(range(32)) + struct.pack('<Q', nonce)
        bad = [head + bytes(pair) for pair in [(4, 0), (255, 1), (0, 2), (3, 255)]]
        for v in range(2):
            yield head + bytes([(flags//2) % 4, v]), b'', flags, bad


d['compare'](cases())
