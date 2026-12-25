"""Cross-check linked dependency bodies and reserve/escape choices, no new windows.

From repository root run python3 -B research/work-items/RE-006-book-tif-25da9d0/dependencies.py
and compare stdout to dependencies.log. Reuses existing RE-002 placed bodies.
The two sets of equal-length helpers handle the same roles in different
regions. These checks select them by the links in rebuilt code. They do
not establish that the local helper models compile identically, or prove
the rest of the dependency graph, runtime dispatch or allocation behavior.
"""
from pathlib import Path
import struct
import sys

ITEMS = Path('research/work-items')
sys.path.insert(0, str(ITEMS/'RE-006-book-payload-51953f0'))
from payload import census, digest

assert __debug__
t = census.Target()
print(census.SHA)
sources = {
    'json-compound-writers': [(0x26077c0, 520), (0x4713ba0, 2082)],
    'json-string-writers': [(0x25bf330, 702), (0x46708b0, 2106)],
    'sort-reverse': [(0x231e050, 2354), (0x43bd910, 16969)],
    'json-vec-integers': [(0x37be790, 2210)],
    'sysroot-call': [(0x1680e60, 3304)],
    'serde-json-helper': [(0x5c54800, 19697)],
}
code = {}
for slug, pairs in sources.items():
    data = (ITEMS/f'RE-002-node115-{slug}-link'/'linked-code.bin').read_bytes()
    for va, offset in pairs:
        n = t.fde[va]-va
        code[va] = data[offset:offset+n]
        assert code[va] == t.read(va, n)
        print(slug, hex(va), offset, n, digest(code[va]))
    if len(pairs) == 2:
        a, b = [v for v, _ in pairs]
        assert len(code[a]) == len(code[b]) and code[a] != code[b]
fields = (ITEMS/'RE-006-book-fields-260cdc0'/'bodies.bin').read_bytes()
code[0x260cdc0], code[0x44f43f0] = fields[:283], fields[283:]
code[0x25da9d0] = (ITEMS/'RE-006-book-tif-25da9d0'/'bodies.bin').read_bytes()
for va, body in code.items():
    assert body == t.read(va, t.fde[va]-va)


def call(va, off, dest, indirect=False):
    prefix = b'\xff\x15' if indirect else b'\xe8'
    assert code[va][off:off+len(prefix)] == prefix
    field = off+len(prefix)
    addr = va+field+4+struct.unpack_from('<i', code[va], field)[0]
    if indirect:
        assert t.read(addr, 8) == bytes(8)
        addr = t.rel[addr]
    assert addr == dest and dest in code
    print(hex(va), hex(off), 'RELATIVE' if indirect else 'direct', hex(dest))


for writer, key, escape, grow in [(0x260cdc0, 0x26077c0, 0x25bf330, 0x231e050),
                                  (0x44f43f0, 0x4713ba0, 0x46708b0, 0x43bd910)]:
    lower = writer == 0x260cdc0
    call(writer, 0x17 if lower else 0x20, key)
    call(writer, 0xaf if lower else 0x82, 0x5c54800, True)
    call(writer, 0xca if lower else 0x9d, 0x1680e60, True)
    for offset in ([0xe3, 0x10a] if lower else [0xb6]):
        call(writer, offset, grow)
    call(key, 0x13a, escape)
    for offset in (0xf0, 0x192, 0x1b3, 0x1d4, 0x1f9):
        call(key, offset, grow)
    for offset in (0x151, 0x180, 0x1ae, 0x216):
        call(escape, offset, grow)
call(0x260cdc0, 0x87, 0x25da9d0)
call(0x25da9d0, 0x73, 0x25bf330)
for offset in (0xac, 0xcf):
    call(0x25da9d0, offset, 0x231e050)
call(0x44f43f0, 0x5a, 0x37be790)
call(0x37be790, 0x18d, 0x43bd910)
