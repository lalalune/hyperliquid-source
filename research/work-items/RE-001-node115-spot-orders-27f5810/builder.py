"""Additional build of the spot readers' shared callee. No registry entries."""
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-untriggered-map-27ffea0'))
from compare import c, fde_extents, helper_checks, imports, sha, unwind

BUILD = 0x2d9e0c0
CONTROL = 0x2d9de90
# The three differences in the control are collect, stable sort and deque drop.
EXPECTED = (
    (128, 9, 0x64df4a0, '_rjem_sdallocx'),
    (308, 4, 0x23ac770, 'FromIterator'),
    (351, 9, 0x64df4a0, '_rjem_sdallocx'),
    (389, 4, 0x24d0c60, 'shrink_to'),
    (480, 4, 0x26c8a00, 'insertion_sort_shift_left'),
    (502, 9, 0x64e81a8, 'driftsort_main'),
    (518, 4, 0x2de0120, 'Vec<'),
    (526, 4, 0x63f0a50, '_Unwind_Resume'),
    (539, 4, 0x2de5730, 'VecDeque<'),
    (547, 4, 0x63f0a50, '_Unwind_Resume'),
    (553, 9, 0x64df4c0, 'panic_in_cleanup'),
)
POINTERS = {0x64df4a0: 0x635de30, 0x64e81a8: 0x36f2d20, 0x64df4c0: 0x1680cab}


def check_cleanup(t, frames, deps, symbol):
    # Resolve the actual Rust callee, including the 92-byte wrapper below
    # census.candidates' size floor. Compare both in the five-unit build.
    expected = {
        0x2de5730: [(8, 4, 0x24fc7a0), (42, 9, 0x64df4a0),
                    (80, 9, 0x64df4a0), (88, 4, 0x63f0a50)],
        0x24fc7a0: [(off, 9, 0x64df4a0) for off in (118, 295, 327)],
    }
    for a, fields in expected.items():
        size = frames[a]['end'] - a
        if not (size == t.fde[a] - a == (92 if a == 0x2de5730 else 333)):
            raise AssertionError()
        [(obj, fn)] = [(obj, fn) for path in c.objects(deps, 'map_rows')
                       for obj in [c.Obj(path)] for fn in obj.funcs
                       if len(fn[1]) == size and c.demangle([fn[0]])[0] == symbol]
        body = t.read(a, size)
        rows = c.rows_for(fn)
        diff = c.byte_progress.compare(fn[1], body, rows)
        if not (diff['relocation_qualified'] and not c.operand_check(t, obj, fn, a)[1]):
            raise AssertionError()
        print('cleanup', hex(a), symbol, 'source', sha(fn[1]), 'target', sha(body))
        print(json.dumps(diff, sort_keys=True))
        names = [s.name or obj.sections[s['st_shndx']].name.removeprefix('.text.')
                 for _, _, s, _ in fn[2]]
        for row, name, (off, kind, dst) in zip(rows, c.demangle(names), fields, strict=True):
            if not ((row['offset'], row['type'], row['addend']) == (off, kind, -4)):
                raise AssertionError()
            if not (a + off + 4 + struct.unpack_from('<i', body, off)[0] == dst):
                raise AssertionError()
            if kind == 9:
                if not (name == '_rjem_sdallocx' and t.rel[dst] == POINTERS[dst]):
                    raise AssertionError()
            elif dst == 0x63f0a50:
                if not (name == '_Unwind_Resume'):
                    raise AssertionError()
            else:
                if not ('SpotMarket' in name and 'as core::ops::drop::Drop' in name):
                    raise AssertionError()
                symbol = name
            print(off, kind, -4, hex(dst), name)
        if a == 0x2de5730:
            print('unwind', json.dumps(unwind(t, obj, fn, frames[a]), sort_keys=True))
            continue
        # No LSDA on the two-span VecDeque loop. Compare the FDE range,
        # empty augmentation and all CFI instructions after initial_location.
        if not (frames[a]['lsda'] is None):
            raise AssertionError()
        [(i, pos)] = [(i, off) for i, s in enumerate(obj.sections) if s.name == '.eh_frame'
                      for off, (k, sym, add) in obj.relocs[i].items()
                      if k == 2 and sym['st_shndx'] == fn[3] and add == fn[4]]
        eh = obj.bytes(i)
        fde = frames[a]['fde']
        if not (eh[pos-8:pos-4] == t.read(fde, 4) == struct.pack('<I', 72)):
            raise AssertionError()
        if not (eh[pos+4:pos+68] == t.read(fde+12, 64)):
            raise AssertionError()
        if not (eh[pos+4:pos+9] == struct.pack('<IB', size, 0)):
            raise AssertionError()
        print('no LSDA', hex(fde), 'CFI', eh[pos+9:pos+68].hex())
        for off in (0x80, 0xf0):
            if not (body[off:off+7][3:] == struct.pack('<I', 224)):
                raise AssertionError()
            changed = bytearray(body)
            changed[off+3] ^= 1
            if not (not c.byte_progress.compare(fn[1], changed, rows)['relocation_qualified']):
                raise AssertionError()
            print('rejected stride change', hex(a + off))


def check(deps, five):
    t = c.Target()
    print('builder check node115', c.SHA)
    imports(t)
    visitors = json.loads((HERE / 'census.json').read_bytes())['windows']
    if not (len(visitors) == 2):
        raise AssertionError()
    for w in visitors:
        [call] = [r for r in w['relocations'] if r['destination'] == hex(BUILD)]
        site = w['start'] + call['offset']
        if not (t.read(site-1, 5) == b'\xe8' + struct.pack('<i', BUILD - site - 4)):
            raise AssertionError()
    helpers = (0x24d0c60, 0x26c8a00, 0x2de0120)
    t.bylen.clear()
    for a in (BUILD, *helpers):
        t.bylen[t.fde[a] - a].append(a)
    found = c.candidates(t, deps, 'map_rows')
    [(obj, fn)] = found[BUILD]
    name = c.demangle([fn[0]])[0]
    if not ('SpotMarket' in name and name.startswith('small_map::build::build::<')):
        raise AssertionError()
    for w in visitors:
        [record] = [r for r in w['relocations'] if r['destination'] == hex(BUILD)]
        if not (record['symbol'] == name):
            raise AssertionError()
    frames = {f['start']: f for f in fde_extents.eh_frame_records(t.raw)[1]}
    if not (len(fn[1]) == frames[BUILD]['end'] - BUILD == t.fde[BUILD] - BUILD == 557):
        raise AssertionError()
    if not (not c.operand_check(t, obj, fn, BUILD)[1]):
        raise AssertionError()
    body = t.read(BUILD, 557)
    control = t.read(CONTROL, 557)
    if not (t.fde[CONTROL] == CONTROL + 557):
        raise AssertionError()
    rows = c.rows_for(fn)
    diff = c.byte_progress.compare(fn[1], body, rows)
    if not (diff['relocation_qualified']):
        raise AssertionError()
    print(name, 'object', sha(fn[1]), 'target', sha(body))
    print(json.dumps(diff, sort_keys=True))
    print('unwind', json.dumps(unwind(t, obj, fn, frames[BUILD]), sort_keys=True))
    if not (c.byte_progress.compare(fn[1], control, rows)['relocation_qualified']):
        raise AssertionError()
    # Flip the 64-element threshold in the target.
    if not (body[0x105:0x109] == bytes.fromhex('4983fc40')):
        raise AssertionError()
    changed = bytearray(body)
    changed[0x108] ^= 1
    if not (not c.byte_progress.compare(fn[1], changed, rows)['relocation_qualified']):
        raise AssertionError()
    names = [sym.name or obj.sections[sym['st_shndx']].name.removeprefix('.text.')
             for _, _, sym, _ in fn[2]]
    symbols, changes = {}, {}
    for row, sym, (off, kind, want, tag) in zip(rows, c.demangle(names), EXPECTED, strict=True):
        if not (row['type'] == kind and row['offset'] == off and row['addend'] == -4):
            raise AssertionError()
        if not (tag in sym):
            raise AssertionError()
        dst = BUILD + off + 4 + struct.unpack_from('<i', body, off)[0]
        other = CONTROL + off + 4 + struct.unpack_from('<i', control, off)[0]
        if not (dst == want):
            raise AssertionError()
        if kind == 9:
            if not (t.rel[dst] == POINTERS[dst] and t.rel[dst] in t.fde):
                raise AssertionError()
        else:
            if not (dst in t.fde or dst == 0x63f0a50):
                raise AssertionError()
        if dst != other:
            changes[off] = other
        symbols[dst] = sym
        print(off, kind, -4, hex(dst), tag, 'control', hex(other))
    if not (changes == {308: 0x23a26f0, 502: 0x64e81a0, 539: 0x2de56d0}):
        raise AssertionError()
    helper_checks(t, found, symbols, helpers)
    check_cleanup(t, frames, five, symbols[0x2de5730])


if __name__ == '__main__':
    check(Path(sys.argv[1]), Path(sys.argv[2]))
