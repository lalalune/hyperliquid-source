#!/usr/bin/env python3
"""Print linked VAs and the original bytes for the selected #115 decision paths."""
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack
import subprocess
import sys

sys.path.insert(0, 'tools')
from elf_index import sections
from fde_extents import eh_frame_records

target = Path('artifacts/node/115/hl-node')
image = target.read_bytes()
digest = sha256(image).hexdigest()
if digest != 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301':
    raise SystemExit('wrong node #115 artifact')
print('node #115 SHA-256', digest)
sec = {s['name']: s for s in sections(image)}
ranges = eh_frame_records(image)[1]


def read(address, size):
    for s in sec.values():
        i = address - s['address']
        if s['flags'] & 2 and s['type'] != 8 and 0 <= i <= s['size'] - size:
            offset = s['offset'] + i
            return image[offset:offset + size]
    raise ValueError(hex(address))


rela = sec['.rela.dyn']
writers = {}
for slot, info, addend in iter_unpack('<QQq', read(rela['address'], rela['size'])):
    if slot in (0x64e1cf0, 0x64e1c58, 0x64e1c78, 0x64e1ba0, 0x64e1ba8, 0x64e1bb0,):
        if info != 8 or slot in writers:
            raise ValueError('unexpected relocation at ' + hex(slot))
        writers[slot] = addend
if len(writers) != 6:
    raise ValueError('missing RELATIVE writer')
for slot, destination in sorted(writers.items()):
    print(f'{slot:#x} RELATIVE -> {destination:#x}')


# Half-open instruction selections. FDEs are unwind extents only.
for start, end in [
    (0x5656e9b, 0x5656ecb),
    (0x5657158, 0x5657185),
    (0x5657409, 0x5657439),
    (0x56576c6, 0x56576f3),
    (0x5657977, 0x56579a7),
    (0x5657c34, 0x5657c61),
    (0x5657ef3, 0x5657efe),
    (0x5658258, 0x5658285),
    (0x1638d2d, 0x1638d35),
    (0x16318c0, 0x16318d9),
    (0x16319e0, 0x1631a11),
    (0x1631add, 0x1631b4c),
    (0x1631c55, 0x1631c96),
    (0x1631d21, 0x1631d99),
    (0x1631df5, 0x1631e65),
    (0x16382c0, 0x16382d4),
    (0x1638365, 0x163837d),
    (0x162cee0, 0x162cf3b),
    (0x162cfa0, 0x162cfc7),
]:
    owner, = (r for r in ranges if r['start'] <= start < end <= r['end'])
    print(f"FDE {owner['start']:#x}..{owner['end']:#x}  slice {start:#x}..{end:#x}", flush=True)
    subprocess.run(['objdump', '-d', '-Mintel', '--insn-width=16',
                    f'--start-address={start}', f'--stop-address={end}', target], check=True)
