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
    if slot in (0x64bb110, 0x644afc0, 0x64e0b18, 0x64e0918, 0x64df9f0, 0x64efeb8, 0x64efec0,):
        if info != 8 or slot in writers:
            raise ValueError('unexpected relocation at ' + hex(slot))
        writers[slot] = addend
if len(writers) != 7:
    raise ValueError('missing RELATIVE writer')
for slot, destination in sorted(writers.items()):
    print(f'{slot:#x} RELATIVE -> {destination:#x}')

print('0x43ada2', read(0x43ada2, 25))
print('0x64bb110', read(0x64bb110, 24))
print('0x644afc0', read(0x644afc0, 24))
print('0x445e7d', read(0x445e7d, 45))
print('0x465b31', read(0x465b31, 14))
# Half-open instruction selections. FDEs are unwind extents only.
for start, end in [
    (0x5ab4bfe, 0x5ab4cf9),
    (0x2b7903f, 0x2b7912e),
    (0x150b310, 0x150b487),
    (0x150b590, 0x150b5ee),
    (0x150b72c, 0x150b835),
    (0x150b91b, 0x150b92d),
]:
    owner, = (r for r in ranges if r['start'] <= start < end <= r['end'])
    print(f"FDE {owner['start']:#x}..{owner['end']:#x}  slice {start:#x}..{end:#x}", flush=True)
    subprocess.run(['objdump', '-d', '-Mintel', '--insn-width=16',
                    f'--start-address={start}', f'--stop-address={end}', target], check=True)

# Local controls intentionally operate on a copy after image authentication.
def check_filter(code):
    if (code[:2] != b'\x83\xf8' or code[3:6] != b'\x77\x0e\xb9'
            or code[10:15] != bytes.fromhex('0f a3 c1 0f 82')):
        raise ValueError('expected cmp / ja / mov / bt / jb')
    limit = code[2]
    bits = int.from_bytes(code[6:10], 'little')
    destination = 0x150b3ec + int.from_bytes(code[15:19], 'little', signed=True)
    if destination != 0x150b91b:
        raise ValueError('changed carry target')
    excluded = {1, 2, 6, 7, 8, 10, 11, 12, 13, 16, 19, 20, 26}
    for tls in (0, 1):
        for selector in range(256):
            skip = tls and selector <= limit and (bits >> (selector % 32)) & 1
            if bool(skip) != bool(tls and selector in excluded):
                raise ValueError(f'filter changed for {tls=} {selector=}')


original = read(0x150b3d9, 19)
check_filter(original)
print('512/512 TLS and selector cases agree')
for index, mask in [(2, 1 << 5), (6, 1), (14, 1), (15, 1)]:
    changed = bytearray(original)
    changed[index] ^= mask
    try:
        check_filter(changed)
    except ValueError as error:
        print(f'rejected mutation at {0x150b3d9 + index:#x}: {error}')
    else:
        raise ValueError('undetected filter mutation')
