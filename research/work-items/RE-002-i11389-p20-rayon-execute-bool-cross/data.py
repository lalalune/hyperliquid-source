#!/usr/bin/env python3
"""Print the data references of 0x566b610 in node 115: the 0x36-byte panic message at 0x928cb4 and the two
core::panic::Location objects at 0x64a88c8 and 0x64ab630 (file pointer from the R_X86_64_RELATIVE entry, length, line,
column)."""
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402

data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
secs = sections(data)


def offset(address):
    for s in secs:
        if s['address'] <= address < s['address'] + s['size'] and s['type'] != 8:
            return s['offset'] + address - s['address'], s['name']
    raise SystemExit('unmapped %x' % address)


at, name = offset(0x928CB4)
print('0x928cb4 %s %r' % (name, data[at:at + 0x36].decode()))
rela = next(s for s in secs if s['name'] == '.rela.dyn')
targets = {}
for i in range(rela['offset'], rela['offset'] + rela['size'], 24):
    where, info, addend = struct.unpack_from('<QQq', data, i)
    if where in (0x64A88C8, 0x64AB630) and info & 0xffffffff == 8:
        targets[where] = addend
for loc in (0x64A88C8, 0x64AB630):
    at, name = offset(loc)
    length, line, column = struct.unpack_from('<QII', data, at + 8)
    path_at, _ = offset(targets[loc])
    print('0x%x %s Location file %r line %d column %d' % (loc, name, data[path_at:path_at + length].decode(), line, column))
