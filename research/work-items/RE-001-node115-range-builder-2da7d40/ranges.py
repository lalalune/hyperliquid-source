"""RE-001 #3906. Hyperliquidity builder shared by five spot range readers."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-compact-builders-2da4e70'))
from compact import FIXED, FREE, RESUME, c, check_cie, edge, fde_extents, helper, lea
from compact import imported, linked, resolve, sha, unwind
from builders import PANIC

A = 0x2da7d40
NAME = 'small_map::build::build::<alt_state_decode::exch::Spot, core::option::Option<map_rows::Range>>'
TREE, SLOT, SORT = 0x239e9f0, 0x64e8458, 0x36e7630
SHRINK, INSERT, VECTOR, DEQUE = 0x24cf590, 0x26cc060, 0x2dddcd0, 0x2de25b0
EXPECTED = [FREE, TREE, FREE, SHRINK, INSERT, SLOT, VECTOR, RESUME, DEQUE, RESUME, PANIC]


def paths(t):
    for parent, field, site, dispatch in [
        (0x1a5d780, 0x1a5e53c, 0x1a5da73, 0x1923450),
        (0x1eeb790, 0x1eebf29, 0x1eebb21, 0x2d88950),
    ]:
        edge(t, parent, site, dispatch)
        label = b'spot_to_rangeensure_order_bucket_guardstruct Hyperliquidity with 2 elements'
        if not (parent < field < t.fde[parent] and t.read(lea(t, field), len(label)) == label):
            raise AssertionError()
        print(hex(parent), hex(field), hex(lea(t, field)), label, hex(site), hex(dispatch))
    for dispatch, site, reader, item, elem, build in [
        (0x1923450, 0x1923585, 0x27b7180, 0x27b7322, 0x1bba6d0, 0x27b73d0),
        (0x2d88950, 0x2d88b85, 0x27be710, 0x27be83d, 0x22a83b0, 0x27be950),
        (0x1923450, 0x1923633, 0x27f36d0, 0x27f379d, 0x18caef0, 0x27f3840),
        (0x2d88950, 0x2d88a41, 0x2803960, 0x28039e3, 0x1de8960, 0x2803ac6),
        (0x1923450, 0x1923948, 0x280c9a0, 0x280ca93, 0x2648420, 0x280cb20),
    ]:
        edge(t, dispatch, site, reader)
        edge(t, reader, item, elem)
        edge(t, reader, build, A)
        print('dispatch and two calls', *map(hex, (dispatch, site, reader, item, elem, build, A)))
    for load, label in [(0x27b7257, b'Spot'), (0x22a849a, b'Range'), (0x1bbb25b, b'order_sz'),
                        (0x1bbb51e, b'points'), (0x1f88e7e, b'order_sz'), (0x1f8933b, b'points')]:
        if not (t.read(lea(t, load), len(label)) == label):
            raise AssertionError()
        print(hex(load), hex(lea(t, load)), label)
    if not (t.read(A+0x4c, 4) == bytes.fromhex('483b5128')):
        raise AssertionError()
    if not (t.read(A+0x90, 2) == bytes.fromhex('7eee')):
        raise AssertionError()
    if not (t.read(A+0xa7, 4) == bytes.fromhex('4983fc40')):
        raise AssertionError()
    if not (t.rel[SLOT] == SORT):
        raise AssertionError()


def load(root, count):
    files = sorted(root.glob('map_rows_bin.map_rows.*.rcgu.o'))
    if not (len(files) == count):
        raise AssertionError()
    public, named = {}, {}
    for path in files:
        o = c.Obj(path)
        exports = {s.name for s in o.st.iter_symbols() if s['st_info']['bind'] != 'STB_LOCAL'}
        for fn in o.funcs:
            if fn[0] in exports:
                if not (fn[0] not in public):
                    raise AssertionError()
                public[fn[0]] = o, fn
            if 'Range' in fn[0]:
                named.setdefault(c.demangle([fn[0]])[0], []).append((o, fn))
    return public, named


def children(t, frames, owner, fn, public, d, alternate, control_names=None):
    expected = {
        TREE: [0x22c3b30, 0x64df480, 0x1d18080, FREE, INSERT, 0x64df490, 0x64e5150, 0x242b9e0, RESUME],
        SORT: [0x64df498, 0x64df480, 0x3eb6c90, FREE, 0x64df498, 0x36d06a0, RESUME],
        0x36ed410: [0x64df498, 0x64df480, 0x3e71cd0, FREE, 0x64df498, 0x36d06a0, RESUME],
        DEQUE: [0x24fe430, FREE, FREE, RESUME],
        VECTOR: [FREE, FREE],
    }[d]
    if not (linked(d, t.read(d, len(fn[1])), c.rows_for(fn)) == expected):
        raise AssertionError()
    print('child destinations', hex(d), *map(hex, expected))
    for (off, k, sym, add), dst in zip(fn[2], expected, strict=True):
        if not (add == -4 and k in (4, 9)):
            raise AssertionError()
        if dst in FIXED or dst in (0x64df480, 0x64df490, 0x64df498):
            continue
        u, g = resolve(owner, sym, public)
        a = t.rel[dst] if k == 9 else dst
        h = helper(t, u, g, a)
        print('resolved', hex(d), off, hex(a), h)
        if a in (0x36ed410, 0x36d06a0, 0x242b9e0):
            if not (h['status'] == 'length'):
                raise AssertionError()
            name = c.demangle([g[0]])[0]
            pool, symbols = alternate
            options = [(v, f) for v, f in symbols[name] if len(f[1]) == t.fde[a]-a]
            if not (options and len({f[1] for v, f in options}) == 1):
                raise AssertionError()
            for v, f in options:
                aux = helper(t, v, f, a)
                if not (aux['status'] == 'qualified'):
                    raise AssertionError()
            print('alternate', hex(a), len(options), aux)
            if a == 0x36ed410:
                if not ('FromIterator' in name and dst == 0x64e5150):
                    raise AssertionError()
                if not (helper(t, v, f, SORT)['status'] == 'qualified'):
                    raise AssertionError()
                children(t, frames, v, f, pool, a, (public, control_names))
        else:
            if not (h['status'] == 'qualified'):
                raise AssertionError()
            if frames[a]['lsda'] is not None:
                unwind(t, u, g, frames[a])
                check_cie(t, u, g, frames[a])


def run(root):
    t = c.Target()
    print('node115', c.SHA)
    imported(t)
    paths(t)
    frames = {f['start']: f for f in fde_extents.eh_frame_records(t.raw)[1]}
    public, main = load(root, 4)
    other, control = load(Path(str(root)+'10'), 10)
    selected = main[NAME]
    [(obj, f)] = selected
    if not (frames[A]['end'] == t.fde[A] == A+len(f[1]) == A+462):
        raise AssertionError()
    code, rel = t.read(A, len(f[1])), c.rows_for(f)
    result = c.byte_progress.compare(f[1], code, rel)
    if not (result['relocation_qualified'] and result['equal_non_relocation_bytes'] == 418):
        raise AssertionError()
    counts, bad, _ = c.operand_check(t, obj, f, A)
    if not (not bad and linked(A, code, rel) == EXPECTED):
        raise AssertionError()
    print(hex(A), hex(t.fde[A]), NAME)
    print(sha(f[1]), sha(code), 'raw', result['raw_equal_bytes'], 'outside 418')
    eh = unwind(t, obj, f, frames[A])
    eh['cie_hex'] = check_cie(t, obj, f, frames[A])
    print('FDE', hex(eh['fde']), 'CFI', eh['cfi_hex'], 'LSDA', eh['lsda_hex'])
    helpers = {}
    for r, dst, (_, k, sym, add) in zip(rel, EXPECTED, f[2], strict=True):
        if not (k == (9 if dst in (FREE, SLOT, PANIC) else 4) and add == -4):
            raise AssertionError()
        r['destination'] = hex(dst)
        if k == 9:
            r['pointee'] = hex(t.rel[dst])
        print(r['offset'], k, add, dst-A-r['offset']-4, hex(dst))
        if dst in FIXED:
            if not (sym.name.endswith(FIXED[dst])):
                raise AssertionError()
            continue
        owner, child = resolve(obj, sym, public)
        name = c.demangle([child[0]])[0]
        if not ('Range' in name):
            raise AssertionError()
        r['symbol'] = name
        d = SORT if dst == SLOT else dst
        h = helper(t, owner, child, d)
        print('main', hex(d), h)
        if d == TREE:
            if not (h['status'] == 'length' and h['compiled'] == 2822):
                raise AssertionError()
            [(owner, child)] = control[name]
            h['control'] = helper(t, owner, child, TREE)
            if not (h['control']['status'] == 'qualified'):
                raise AssertionError()
            print('collector', hex(d), h['control'])
            children(t, frames, owner, child, other, TREE, (public, main), control)
        else:
            if not (h['status'] == 'qualified'):
                raise AssertionError()
            if d in (SORT, DEQUE, VECTOR):
                children(t, frames, owner, child, public, d, (other, control))
        if frames[d]['lsda'] is not None:
            h['matched_unwind'] = unwind(t, owner, child, frames[d])
            check_cie(t, owner, child, frames[d])
        helpers[hex(d)] = h
    if not (len(helpers) == 6):
        raise AssertionError()
    for delta in (-1, 1):
        if not (not c.byte_progress.compare(f[1], t.read(A+delta, len(code)), rel)['relocation_qualified']):
            raise AssertionError()
    masked = {r['offset']+j for r in rel for j in range(4)}
    for i in range(len(code)):
        flip = bytearray(code)
        flip[i] ^= 1
        if not (c.byte_progress.compare(f[1], flip, rel)['relocation_qualified'] == (i in masked)):
            raise AssertionError()
        if i in masked:
            if not (linked(A, flip, rel) != EXPECTED):
                raise AssertionError()
    same = [a for a in t.bylen[len(code)] if 0x2d90000 <= a < 0x2dc0000]
    if not ([a for a in same if c.byte_progress.compare(
        f[1], t.read(a, len(code)), rel)['relocation_qualified']] == [A]):
        raise AssertionError()
    print('qualified only at', hex(A), 'among', len(same), '462-byte FDEs in [0x2d90000,0x2dc0000)')
    print('rejected two shifts and 462 flips with destination checks')
    row = dict(start=A, end=t.fde[A], component='foundation', dependency=None, caller=hex(0x27f36d0),
               call_site=hex(0x27f3840), symbol='SmallMap spot range '+NAME, rust_symbol=NAME,
               offset=0, body_sha256=sha(f[1]), target_body_sha256=sha(code), unwind=eh,
               comparison=result, raw_equal_bytes=result['raw_equal_bytes'], operands=dict(counts),
               helpers=helpers, relocations=rel)
    doc = dict(target_sha256=c.SHA, crate='map_rows', windows_total=1, bytes_total=len(code),
               raw_equal_bytes=row['raw_equal_bytes'], unique_bodies=1, windows=[row])
    return {'bodies.bin': f[1], 'census.json': (json.dumps(doc, indent=2)+'\n').encode()}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('root', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if not (__debug__):
        raise AssertionError()
    for file, data in run(args.root).items():
        print(file, sha(data))
        if args.write:
            (HERE / file).write_bytes(data)
        else:
            if not ((HERE / file).read_bytes() == data):
                raise AssertionError()
