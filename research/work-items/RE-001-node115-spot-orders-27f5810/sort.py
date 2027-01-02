"""Static check of the SpotMarket builder's stable sort. No extra windows."""
import json
import struct
import sys
from pathlib import Path

from builder import BUILD, c, fde_extents, imports, sha, unwind

MAIN = 0x36f2d20
SORT = 0x3e9b5a0
DROP = 0x36d1500
VEC = 0x3da58d0
FREE = 0x64df4a0
COPY = 0x64df508
QUICK = 0x64ea400
SIZES = {MAIN: 258, SORT: 2077, DROP: 92, VEC: 180}
FIELDS = {
    MAIN: [(92, 0x64df498), (115, 0x64df480), (183, SORT), (215, FREE),
           (229, 0x64df498), (240, DROP), (248, 0x63f0a50), (254, 0x64df4c0)],
    SORT: [(408, QUICK), (1194, COPY), (1408, QUICK), (1536, QUICK),
           (1648, COPY), (1738, COPY), (1877, COPY), (2055, QUICK)],
    DROP: [(8, VEC), (42, FREE), (80, FREE), (88, 0x63f0a50)],
    VEC: [(42, FREE)],
}
SLOTS = {0x64df498: 0x141e264, 0x64df480: 0x6355830, FREE: 0x635de30,
         0x64df4c0: 0x1680cab, QUICK: 0x42e9070}
NAMES = {0x64df498: 'handle_error', 0x64df480: '_rjem_malloc', FREE: '_rjem_sdallocx',
         0x64df4c0: 'panic_in_cleanup', QUICK: 'quicksort::quicksort', COPY: 'memcpy',
         SORT: 'stable::drift::sort', DROP: 'drop_in_place::<alloc::vec::Vec',
         VEC: 'as core::ops::drop::Drop', 0x63f0a50: '_Unwind_Resume'}
# Two alternative paths pass the byte mask. Require the actual destinations.
CONTROLS = {MAIN: (0x36eefe0, {183: 0x3e85c10}),
            SORT: (0x3e85c10, {o: 0x64ea280 for o in (408, 1408, 1536, 2055)}),
            DROP: (0x2de5730, {8: 0x24fc7a0})}


def destination(t, a, off):
    return a + off + 4 + struct.unpack('<i', t.read(a + off, 4))[0]


def frame_check(t, obj, fn, frame):
    if frame['lsda'] is not None:
        return unwind(t, obj, fn, frame)
    [(i, pos)] = [(i, off) for i, s in enumerate(obj.sections) if s.name == '.eh_frame'
                  for off, (k, sym, add) in obj.relocs[i].items()
                  if k == 2 and sym['st_shndx'] == fn[3] and add == fn[4]]
    eh = obj.bytes(i)
    fde = frame['fde']
    n = int.from_bytes(t.read(fde, 4), 'little')
    if not (eh[pos-8:pos-4] == t.read(fde, 4)):
        raise AssertionError()
    if not (eh[pos+4:pos+9] == struct.pack('<IB', len(fn[1]), 0)):
        raise AssertionError()
    if not (eh[pos+4:pos+n-4] == t.read(fde+12, n-8)):
        raise AssertionError()
    return dict(frame, cfi_hex=t.read(fde+17, n-13).hex())


def names(obj, fn):
    return c.demangle([s.name or obj.sections[s['st_shndx']].name.removeprefix('.text.')
                       for _, _, s, _ in fn[2]])


def check(four, twelve):
    t = c.Target()
    print('sort check node115', c.SHA)
    imports(t)
    frames = {f['start']: f for f in fde_extents.eh_frame_records(t.raw)[1]}
    # Take both symbols directly from the four-unit builder.
    if not (destination(t, BUILD, 502) == 0x64e81a8 and t.rel[0x64e81a8] == MAIN):
        raise AssertionError()
    [(obj, fn)] = [(obj, fn) for p in c.objects(four, 'map_rows') for obj in [c.Obj(p)]
                   for fn in obj.funcs if len(fn[1]) == 557 and 'UntriggeredOrder' in fn[0]]
    if not (c.byte_progress.compare(fn[1], t.read(BUILD, 557), c.rows_for(fn))['relocation_qualified']):
        raise AssertionError()
    targets = {(off, kind, add): name for (off, kind, _, add), name
               in zip(fn[2], names(obj, fn), strict=True)}
    symbol = targets[502, 9, -4]
    collect = targets[308, 4, -4]
    if not ('driftsort_main' in symbol and 'SpotMarket' in symbol):
        raise AssertionError()
    if not (destination(t, 0x23ac770, 0x158) == 0x64e55a0):
        raise AssertionError()
    if not (t.rel[0x64e55a0] == 0x36eefe0):
        raise AssertionError()
    want = {MAIN: symbol}
    funcs = {}
    for path in c.objects(twelve, 'map_rows'):
        obj = c.Obj(path)
        for fn in obj.funcs:
            if 'UntriggeredOrder' in fn[0] and (len(fn[1]) in SIZES.values() or
                    'FromIterator' in fn[0] or 'quicksort' in fn[0]):
                funcs.setdefault(c.demangle([fn[0]])[0], []).append((obj, fn))
    for a, size in SIZES.items():
        if not (frames[a]['end'] == t.fde[a] == a + size):
            raise AssertionError()
        copies = funcs[want[a]]
        # Repeated definitions from different CGUs must agree in bytes and operands.
        obj, fn = copies[0]
        rows = c.rows_for(fn)
        for other, f in copies[1:]:
            if not (f[1] == fn[1] and c.rows_for(f) == rows and names(other, f) == names(obj, fn)):
                raise AssertionError()
        body = t.read(a, size)
        result = c.byte_progress.compare(fn[1], body, rows)
        if not (result['relocation_qualified'] and not c.operand_check(t, obj, fn, a)[1]):
            raise AssertionError()
        print(hex(a), want[a], 'copies', len(copies), 'source', sha(fn[1]), 'target', sha(body))
        print(json.dumps(result, sort_keys=True))
        print('unwind', json.dumps(frame_check(t, obj, fn, frames[a]), sort_keys=True))
        for r, name, (off, dst) in zip(rows, names(obj, fn), FIELDS[a], strict=True):
            kind = 9 if dst in SLOTS or dst == COPY else 4
            if not ((r['offset'], r['type'], r['addend']) == (off, kind, -4)):
                raise AssertionError()
            if not (destination(t, a, off) == dst and NAMES[dst] in name):
                raise AssertionError()
            if dst in SLOTS:
                if not (t.rel[dst] == SLOTS[dst] and t.rel[dst] in t.fde):
                    raise AssertionError()
            if dst == QUICK or dst in SIZES:
                previous = want.setdefault(dst, name)
                if not ('SpotMarket' in name and previous == name):
                    raise AssertionError()
            print(off, kind, -4, hex(dst), hex(SLOTS.get(dst, 0)), NAMES[dst])
        if a in CONTROLS:
            alt, expected = CONTROLS[a]
            if not (t.fde[alt] == alt + size):
                raise AssertionError()
            if not (c.byte_progress.compare(fn[1], t.read(alt, size), rows)['relocation_qualified']):
                raise AssertionError()
            changes = {o: destination(t, alt, o) for o, d in FIELDS[a] if destination(t, alt, o) != d}
            if not (changes == expected):
                raise AssertionError()
            print('rejected', hex(alt), [(o, hex(d)) for o, d in changes.items()])
        if a == SORT:
            if not (t.rel[0x64ea280] == 0x4246fd0):
                raise AssertionError()
            if not (body[0x55:0x5c] == bytes.fromhex('4881fe01100000')):
                raise AssertionError()
            changed = bytearray(body)
            changed[0x58] ^= 1
            if not (not c.byte_progress.compare(fn[1], changed, rows)['relocation_qualified']):
                raise AssertionError()
            print('rejected 4097 to 4096 threshold change')

    if not ('FromIterator' in collect and destination(t, BUILD, 308) == 0x23ac770):
        raise AssertionError()
    for name, a, size in [(collect, 0x23ac770, 401), (want[QUICK], SLOTS[QUICK], 3190)]:
        if not ({len(f[1]) for _, f in funcs[name]} == {size}):
            raise AssertionError()
        if not (size != t.fde[a] - a):
            raise AssertionError()
        print('unmatched', hex(a), 'object', size, 'target', t.fde[a] - a, name)


if __name__ == '__main__':
    check(Path(sys.argv[1]), Path(sys.argv[2]))
