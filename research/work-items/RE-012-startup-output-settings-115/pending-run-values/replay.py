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
    if slot in (0x64e1c58, 0x64e1ba8, 0x64e1b90, 0x64e1cb8,):
        if info != 8 or slot in writers:
            raise ValueError('unexpected relocation at ' + hex(slot))
        writers[slot] = addend
if len(writers) != 4:
    raise ValueError('missing RELATIVE writer')
for slot, destination in sorted(writers.items()):
    print(f'{slot:#x} RELATIVE -> {destination:#x}')

print('0x43cc1b', read(0x43cc1b, 61))
# Half-open instruction selections. FDEs are unwind extents only.
for start, end in [
    (0x5657ef3, 0x5657efe),
    (0x5659362, 0x565936d),
    (0x1631b71, 0x1631b90),
    (0x1631c6e, 0x1631ca0),
    (0x163a09d, 0x163a0b2),
    (0x163a0fd, 0x163a11c),
    (0x163a195, 0x163a1a2),
    (0x163a1e2, 0x163a204),
    (0x163a215, 0x163a23f),
    (0x163a2f3, 0x163a307),
    (0x163a366, 0x163a39f),
    (0x16311b7, 0x16311e9),
    (0x162c956, 0x162c96b),
    (0x162cd8f, 0x162ce57),
    (0x163128d, 0x1631296),
    (0x16316a0, 0x1631725),
    (0x16317d2, 0x16317f3),
    (0x1632f83, 0x1632fa2),
    (0x1634356, 0x16343d7),
    (0x164dfde, 0x164e065),
    (0x164ed87, 0x164ed97),
    (0x164ee94, 0x164eea9),
    (0x164eefb, 0x164ef2d),
    (0x1652fae, 0x1653027),
    (0x1650196, 0x16501ad),
    (0x1650aaa, 0x1650abe),
    (0x1650ba5, 0x1650bbc),
    (0x1650c69, 0x1650ccd),
    (0x167273d, 0x1672744),
]:
    owner, = (r for r in ranges if r['start'] <= start < end <= r['end'])
    print(f"FDE {owner['start']:#x}..{owner['end']:#x}  slice {start:#x}..{end:#x}", flush=True)
    subprocess.run(['objdump', '-d', '-Mintel', '--insn-width=16',
                    f'--start-address={start}', f'--stop-address={end}', target], check=True)
