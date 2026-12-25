"""Slot 30 and 46 static writer replay for empty validator profile trees."""
from pathlib import Path
import runpy
import struct

here = Path(__file__).resolve().parent
ctx = runpy.run_path(str(here.parent / 'type-only-and-schedule/compare.py'))
elf = ctx['elf']
elf.packet = here.parent / 'account-vault-records'
elf.arm(30, b'SignValidatorSetUpdateAction', 0x29acf90)
elf.arm(46, b'VoteEthFinalizedValidatorSetUpdateAction', 0x29ad750)
ctx['trace']([30, 46], [0x29acf90, 0x29ad750, 0x23cbaa0, 0x220b550, 0x2dd30f0])
for va, target in [(0x2755900, 0x2bce570), (0x2755c50, 0x2bcbbf0)]:
    ins = elf.code(va, elf.extents[va])
    j, = [n for n, i in enumerate(ins) if i.mnemonic == 'call' and i.op_str == hex(target)]
    for i in ins[j-6:j+1]:
        elf.show(i)


def cases():
    for flags in range(32):
        epoch = ctx['delayed'].NUMBERS[(flags // 2) % 10]
        for tag in (0xa4, 0xb4):
            action = struct.pack('<5Q', tag, 0, 0, 0, epoch)
            if tag == 0xa4:
                r = [0, 1, 1 << 255, 2**256-1][flags % 4]
                action += r.to_bytes(32, 'little') + bytes(range(32)) + bytes([epoch & 255])
            # Unsupported root and inconsistent null tree length are adapter controls.
            bad = [action[:at] + struct.pack('<Q', 1) + action[at+8:] for at in (8, 24)]
            yield action, b'', flags, bad


ctx['compare'](cases())
