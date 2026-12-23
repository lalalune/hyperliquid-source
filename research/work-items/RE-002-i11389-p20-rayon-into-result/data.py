#!/usr/bin/env python3
"""Print the two data references of 0x5448770 / 0x5448ea0 in node 115: the panic message at 0x928c8c and the
core::panic::Location at 0x64a8868 (file pointer from its R_X86_64_RELATIVE entry, length, line, column)."""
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


at, name = offset(0x928C8C)
print('0x928c8c %s %r' % (name, data[at:at + 40].decode()))
rela = next(s for s in secs if s['name'] == '.rela.dyn')
target = None
for i in range(rela['offset'], rela['offset'] + rela['size'], 24):
    where, info, addend = struct.unpack_from('<QQq', data, i)
    if where == 0x64A8868 and info & 0xffffffff == 8:
        target = addend
at, name = offset(0x64A8868)
length, line, column = struct.unpack_from('<QII', data, at + 8)
path_at, _ = offset(target)
print('0x64a8868 %s Location file %r line %d column %d' % (name, data[path_at:path_at + length].decode(), line, column))
