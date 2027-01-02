"""RE-001. Rerun the serde_json 1.0.140 probe with Cargo lto=false."""
import struct
import sys
from pathlib import Path

sys.path.insert(0, 'research/work-items/RE-001-node115-foundation-json-time')
from replay import census, digest

t = census.Target()
print('node115', digest(t.raw))
deps = Path(sys.argv[1]) / 'x86_64-unknown-linux-gnu/release/deps'
objects = [census.Obj(p) for p in deps.glob('row_reads-*.row_reads.*.rcgu.o')]
objects.extend(census.Obj(p) for p in Path(sys.argv[2]).glob('serde_json*.o'))
rows = {}
for obj in objects:
    for f in obj.funcs:
        symbol = f[0]
        if not any(k in symbol for k in ('visit_map', 'next_key_seed', 'visit_str', 'parse_str')):
            continue
        name, = census.demangle([symbol])
        if '<row_reads::Rows<row_reads::Date,' in name and 'visit_map' in name:
            a = 0x3738670
        elif 'next_key_seed::<core::marker::PhantomData<row_reads::Date>>' in name:
            a = 0x3f47d40
        elif 'NaiveDateVisitor' in name and 'visit_str' in name:
            a = 0x44ebd10
        elif name == '<serde_json::read::StrRead as serde_json::read::Read>::parse_str':
            a = 0x5c56b60
        else:
            continue
        if not (a not in rows):
            raise AssertionError()
        rows[a] = obj, f

for a, expected in [(0x3738670, 588), (0x3f47d40, 192), (0x44ebd10, 63), (0x5c56b60, 619)]:
    obj, f = rows[a]
    body = f[1]
    code = t.read(a, t.fde[a] - a)
    if not (len(body) == expected):
        raise AssertionError()
    print(hex(a), len(body), digest(body), len(code), digest(code))
    if len(code) == len(body):
        result = census.byte_progress.compare(body, code, census.rows_for(f))
        if not (result['relocation_qualified']):
            raise AssertionError()
        print(result)
    else:
        if not (a in (0x3f47d40, 0x44ebd10)):
            raise AssertionError()
        print('extent mismatch')

# Displacements in the last control, the StrRead parser.
slots = [0x64df508, 0x5c55f50, 0x5c567c0, 0x5c57df0, 0x64df508,
         0x5c56600, 0x64c2438, 0x64df570, 0x64c2420, 0x64df570,
         0x64c2408, 0x64df570, 0x5c57df0, 0x64c23f0, 0x64df620]
for (pos, kind, sym, add), slot in zip(f[2], slots, strict=True):
    if not (kind in (2, 4, 9) and add == -4):
        raise AssertionError()
    if not (a + pos + 4 + struct.unpack_from('<i', code, pos)[0] == slot):
        raise AssertionError()
    print(hex(pos), kind, add, hex(slot))
    if kind == 4:
        if not (slot in t.fde):
            raise AssertionError()
    elif kind == 2:
        section, offset, _ = obj.referent(sym, 0)
        loc = struct.unpack_from('<II', obj.bytes(section), offset + 16)
        if not (t.rel[slot] == 0x4365e0):
            raise AssertionError()
        if not (loc == struct.unpack('<II', t.read(slot + 16, 8))):
            raise AssertionError()
        print('Location', *loc)
    elif slot == 0x64df508:
        if not (sym.name == 'memcpy'):
            raise AssertionError()
    else:
        if not (t.rel[slot] == {0x64df570: 0x16817e0, 0x64df620: 0x1680cbf}[slot]):
            raise AssertionError()
