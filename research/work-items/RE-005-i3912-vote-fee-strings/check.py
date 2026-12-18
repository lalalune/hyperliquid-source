"""Trace NewFeeSchedule into its own StrRead implementation, including the escape table."""
import runpy
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

BASE = Path('research/work-items/RE-005-i3912-vote-fee-json')
c = runpy.run_path(str(BASE/'census.py'))
R, require, digest = c['R'], c['require'], c['digest']
PARSE, ESCAPE, SKIP, RESERVE = 0x5c56b60, 0x5c55f50, 0x5c567c0, 0x5c57df0
TREE = 0x5246190
COPY, BOUNDS, INDEX = 0x64df508, 0x64df620, 0x64df570
GOT = {
    0x64df4a0: (0x635de30, "_rjem_sdallocx"), 0x64df830: (0x1680c10, "unwrap_failed"),
    COPY: ('memcpy', 'memcpy'), INDEX: (0x16817e0, 'slice_index_fail'),
    BOUNDS: (0x1680cbf, 'panic_bounds_check'), 0x64df688: (0x141e080, 'grow_one'),
    0x64df498: (0x141e264, 'handle_error'), 0x64df520: (0x1681da0, 'panic_const_add_overflow'),
}
DIRECT = {
    ESCAPE: 'slice_escape', SKIP: '14skip_to_escape', RESERVE: 'do_reserve_and_handle',
    0x5c56600: 'read5error', 0x5c56660: 'read5error', 0x5c566b0: 'read5error',
    0x5c56110: 'parse_unicode_escape', 0x5c569e0: 'skip_to_escape_slow', 0x5c57d00: 'finish_grow',
}
PATHS = {
    TREE: [0x64df4a0]*4 + [0x64a36e8, 0x64df830],
    PARSE: [COPY, ESCAPE, SKIP, RESERVE, COPY, 0x5c56600, 0x64c2438, INDEX,
            0x64c2420, INDEX, 0x64c2408, INDEX, RESERVE, 0x64c23f0, BOUNDS],
    ESCAPE: [0x946230] + [0x64df688]*8 + [0x5c56660, 0x5c566b0, 0x5c56110],
    SKIP: [0x5c569e0, 0x64c2390, BOUNDS, 0x64c23d8, 0x64df520, 0x64c23c0, 0x64df520],
    RESERVE: [0x64df498, 0x5c57d00, 0x64df498],
}


def trace(folder, im, rel):
    fs, _, names = c['extract'](folder)
    raw = b''.join(fs[names[a]][1] for a in c['SIZES'])
    require(raw == (BASE/'bodies.bin').read_bytes(), 'registered bodies')
    read = c['READ']
    _, body, refs = fs[names[read]]
    m, (k, name) = next(ref for ref in refs if ref[0]['offset'] == 428)
    require(k == 'symbol' and 'StrRead' in name and '9parse_str17' in name and
            m == dict(offset=428, width=4, addend=-4, kind=9) and
            body[426:428] == b'\xff\x15' and im.operand(read, 428) == 0x64e08f8 and
            rel[0x64e08f8] == PARSE, 'key reader')
    drop = c['DROP']
    _, cleanup, calls = fs[names[drop]]
    m, (k, tree) = next(ref for ref in calls if ref[0]['offset'] == 130)
    require(k == 'symbol' and 'BTreeMap' in tree and '4drop17' in tree and
            m == dict(offset=130, width=4, addend=-4, kind=4) and
            cleanup[129] == 0xe8 and im.operand(drop, 130) == TREE, 'tree destructor')
    return fs, name, tree


def check(folder, im, rel):
    fs, name, tree = trace(folder/'full', im, rel)
    names, raw = {PARSE: name, TREE: tree}, bytearray()
    for a, targets in PATHS.items():
        path, body, refs = fs[names[a]]
        masks = [m for m, _ in refs]
        require(len(body) == im.ends[a]-a, 'extent')
        stats = c['compare'](body, im.body(a), masks)
        require(stats['relocation_qualified'], 'fixed bytes')
        print(hex(a), hex(im.ends[a]), len(body), 'raw', stats['raw_equal_bytes'],
              'fixed', stats['non_relocation_bytes'], 'fields', len(masks), digest(body))
        with path.open('rb') as f:
            obj = ELFFile(f)
            for (m, (kind, value)), (mask, sym), dst in zip(
                    refs, c['operands'](obj, names[a]), targets, strict=True):
                off = m['offset']
                rk = 9 if dst in GOT else 4 if dst in DIRECT else 2
                require(mask == m == dict(offset=off, kind=rk, width=4, addend=-4) and
                        body[off:off+4] == bytes(4) and im.operand(a, off) == dst, 'binding')
                if rk == 9:
                    addr, role = GOT[dst]
                    require(kind == 'symbol' and role in value and rel[dst] == addr, 'GOT')
                elif rk == 4:
                    require(kind == 'symbol' and DIRECT[dst] in value and
                            names.setdefault(dst, value) == value, 'direct')
                elif dst == 0x946230:
                    require(kind == 'table' and len(value) == 84 and
                            R.refers(im, a, off, (kind, value)), 'escape cases')
                else:
                    require(kind == 'data', 'panic location')
                    c['LOC'][dst] = b'collections/btree/navigate.rs' if a == TREE else b'read.rs'
                    value = c['data_ref'](obj, sym, dst, im, rel, fs)
                print(off, rk, hex(dst), value)
        c['controls'](dict(start=a, relocations=masks,
                           edges=[dict(destination=d) for d in targets]), im, body)
        c['frame'].unwind(im, path, names[a], a)
        raw.extend(body)
    six, parse, old = trace(folder/'six', im, rel)
    require(six[parse][1] == fs[name][1], 'six-unit reader')
    _, code, fields = six[old]
    bad = c['compare'](code, im.body(TREE), [m for m, _ in fields])
    require(len(code) == 845 and len(bad['non_relocation_difference_offsets']) == 14, 'six units')
    print('six-unit tree', bad['non_relocation_difference_offsets'], digest(code))
    other, strict, _ = trace(folder/'strict', im, rel)
    _, code, fields = other[strict]
    escape, = [v for m, (k, v) in fields if k == 'symbol' and 'slice_escape' in v]
    require(len(code) == 614 and len(other[escape][1]) == 440, 'strict-only control')
    print('strict-only 614 / 440', digest(code))
    return bytes(raw)


if __name__ == '__main__':
    first, second = map(Path, sys.argv[1:])
    require(first.resolve() != second.resolve(), 'distinct builds')
    im = R.Image(R.NODE.read_bytes())
    rel = c['dynamic']()
    print('Linux x86-64 node #115', R.SHA)
    raw = check(first, im, rel)
    require(check(second, im, rel) == raw, 'repeat')
    print('same-build string path', len(raw), digest(raw))
