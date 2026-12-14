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
    if slot in (0x64e1cf0, 0x64e1c80,):
        if info != 8 or slot in writers:
            raise ValueError('unexpected relocation at ' + hex(slot))
        writers[slot] = addend
if len(writers) != 2:
    raise ValueError('missing RELATIVE writer')
for slot, destination in sorted(writers.items()):
    print(f'{slot:#x} RELATIVE -> {destination:#x}')

print('0x92a7be', read(0x92a7be, 5))
print('0x447d27', read(0x447d27, 79))
# Half-open instruction selections. FDEs are unwind extents only.
for start, end in [
    (0x564d9a0, 0x564d9de),
    (0x564da9a, 0x564daab),
    (0x1638854, 0x1638866),
    (0x16389b1, 0x16389ba),
    (0x1633b05, 0x1633b5a),
    (0x1633e3e, 0x1633e6d),
    (0x1630c90, 0x1630cb6),
    (0x1631139, 0x1631140),
    (0x1631b90, 0x1631bf7),
    (0x1631d21, 0x1631d89),
    (0x1631ed0, 0x1631f93),
    (0x1635977, 0x1635a0a),
    (0x1673d77, 0x1673d7e),
]:
    owner, = (r for r in ranges if r['start'] <= start < end <= r['end'])
    print(f"FDE {owner['start']:#x}..{owner['end']:#x}  slice {start:#x}..{end:#x}", flush=True)
    subprocess.run(['objdump', '-d', '-Mintel', '--insn-width=16',
                    f'--start-address={start}', f'--stop-address={end}', target], check=True)
