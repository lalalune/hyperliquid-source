"""RE-001 #3906. Verify the SmallMap constructor reached by five annotation readers."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-compact-builders-2da4e70'))
from compact import FIXED, FREE, RESUME, c, check_cie, edge, fde_extents, helper, lea
from compact import imported, linked, resolve, sha, unwind
from builders import PANIC

A = 0x2dae0d0
NAME = 'small_map::build::build::<alt_state_decode::exch::Perp, alt_state_decode::exch::Annotation>'
TREE, SLOT, SORT = 0x23ac460, 0x64e8608, 0x3703c70
VALUE, SHRINK, INSERT, VECTOR, DEQUE = 0x230ac20, 0x24d11e0, 0x26d2c80, 0x2dd7cb0, 0x2ddd150
EXPECTED = [VALUE, FREE, TREE, SHRINK, INSERT, SLOT, VECTOR, RESUME, DEQUE, RESUME, PANIC]


def paths(t):
    for src, call, reader, cleanup in [
        (0x27a1da0, 0x27a2073, 0x27a2133, 0x27a21af),
        (0x27a3a60, 0x27a3c7f, 0x27a3c33, 0x27a3cf9),
        (0x27fe5b0, 0x27fe876, 0x27fe913, 0x27fe984),
        (0x28051c0, 0x2805418, 0x28053c3, 0x280548e),
        (0x281a080, 0x281a341, 0x281a3d3, 0x281a44c),
    ]:
        edge(t, src, call, A)
        edge(t, src, reader, VALUE)
        edge(t, src, cleanup, 0x2775140)
        print('reader, builder call, value and vector drops', *map(hex, (src, call, reader, cleanup)))
    for src, label, dispatch, visitor, site in [
        (0x19fd1b0, 0x19ff453, 0x1c28a60, 0x27fe5b0, 0x1c28f58),
        (0x1ee7330, 0x1ee8dc6, 0x2d5c5d0, 0x28051c0, 0x2d5c6c1),
    ]:
        text = b'perp_to_annotationstruct PerpDex with 4 elements'
        if not (src < label < t.fde[src] and t.read(lea(t, label), len(text)) == text):
            raise AssertionError()
        edge(t, src, 0x19fd611 if visitor == 0x27fe5b0 else 0x1ee77f3, dispatch)
        edge(t, dispatch, site, visitor)
        print('dispatch', hex(src), hex(lea(t, label)), text, hex(dispatch), hex(visitor))
    if not (int.from_bytes(t.read(0x27fe5da, 4), 'little') == (1 << 20)//120):
        raise AssertionError()
    if not (t.read(0x2775179, 4) == bytes.fromhex('486bf078')):
        raise AssertionError()
    if not (t.read(0x2dae174, 4) == bytes.fromhex('4983fc40')):
        raise AssertionError()
    if not (t.rel[SLOT] == SORT and t.rel[0x64e5590] == 0x36e39c0):
        raise AssertionError()


def load(root, suffix, count):
    paths = c.objects(Path(str(root)+'-'+suffix), 'map_rows')
    if not (len(paths) == count):
        raise AssertionError()
    public, named = {}, {}
    for path in paths:
        o = c.Obj(path)
        exports = {s.name for s in o.st.iter_symbols() if s['st_info']['bind'] != 'STB_LOCAL'}
        for f in o.funcs:
            if f[0] in exports:
                if not (f[0] not in public):
                    raise AssertionError()
                public[f[0]] = o, f
            if 'Annotation' in f[0]:
                named.setdefault(c.demangle([f[0]])[0], []).append((o, f))
    return public, named


def collector(t, root, name, frames):
    # A different partition keeps from_iter and the node bulk build separate.
    paths = sorted(Path(str(root)+'-link').glob('retain.map_rows.*.rcgu.o'))
    if not (len(paths) == 10):
        raise AssertionError()
    functions = {}
    for path in paths:
        obj = c.Obj(path)
        for f in obj.funcs:
            functions.setdefault(f[0], []).append((obj, f))
    [(owner, fn)] = [pair for n, pairs in functions.items() if 'Annotation' in n and
                     c.demangle([n])[0] == name for pair in pairs]
    code = t.read(TREE, t.fde[TREE]-TREE)
    if not (len(code) == 380 and len(fn[1]) == 405):
        raise AssertionError()
    rel = c.rows_for(fn)[:7]
    if not ([r['offset'] for r in rel] == [23, 88, 214, 275, 314, 335, 348]):
        raise AssertionError()
    if not (all(r['type'] in (4, 9) and r['addend'] == -4 for r in rel)):
        raise AssertionError()
    if not (linked(TREE, code, rel) == [0x22c5af0, 0x64df480, 0x1d03e90, FREE, INSERT, 0x64df490, 0x64e5590]):
        raise AssertionError()
    if not (linked(TREE, code, [dict(offset=368), dict(offset=376)]) == [0x2428850, RESUME]):
        raise AssertionError()
    h = c.byte_progress.compare(fn[1][:357], code[:357], rel)
    if not (h['relocation_qualified'] and fn[1][357] != code[357]):
        raise AssertionError()
    print('collector prefix only', sha(fn[1]), sha(code), h)
    print('collector tails', fn[1][357:].hex(), code[357:].hex())
    for idx, d in [(0, 0x22c5af0), (2, 0x1d03e90), (4, INSERT)]:
        [(unit, child)] = functions[fn[2][idx][2].name]
        result = helper(t, unit, child, d)
        if not (result['status'] == 'qualified'):
            raise AssertionError()
        if frames[d]['lsda'] is not None:
            result['unwind'] = unwind(t, unit, child, frames[d])
            check_cie(t, unit, child, frames[d])
        print('collector helper', hex(d), result)


def run(root):
    t = c.Target()
    print('node115', c.SHA)
    imported(t)
    paths(t)
    frames = {f['start']: f for f in fde_extents.eh_frame_records(t.raw)[1]}
    public, main = load(root, 'main', 4)
    _, control = load(root, 'control', 8)
    [(obj, f)] = main[NAME]
    if not (frames[A]['end'] == t.fde[A] == A+len(f[1]) == A+428):
        raise AssertionError()
    code, rel = t.read(A, len(f[1])), c.rows_for(f)
    result = c.byte_progress.compare(f[1], code, rel)
    if not (result['relocation_qualified'] and result['equal_non_relocation_bytes'] == 384):
        raise AssertionError()
    counts, bad, _ = c.operand_check(t, obj, f, A)
    if not (not bad and linked(A, code, rel) == EXPECTED):
        raise AssertionError()
    print(hex(A), hex(t.fde[A]), NAME)
    print(sha(f[1]), sha(code), 'raw', result['raw_equal_bytes'], 'outside 384')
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
        if not ('Annotation' in name):
            raise AssertionError()
        r['symbol'] = name
        d = SORT if dst == SLOT else dst
        h = helper(t, owner, child, d)
        if not (h['status'] == ('length' if d in (TREE, SORT) else 'qualified')):
            raise AssertionError()
        print('main', hex(d), h)
        if d == TREE:
            if not (h['compiled'] == 3784 and name not in control):
                raise AssertionError()
            collector(t, root, name, frames)
        if d == SORT:
            [(u, g)] = control[name]
            aux = helper(t, u, g, d)
            print('control', hex(d), aux)
            h['control'] = aux
            if not (aux['status'] == 'qualified' and h['compiled'] == 245):
                raise AssertionError()
            owner, child = u, g
            twin = t.rel[0x64e5590]
            if not (helper(t, u, g, twin)['status'] == 'qualified'):
                raise AssertionError()
            if not (linked(twin, t.read(twin, 252), c.rows_for(g))[2] == 0x3e59970):
                raise AssertionError()
            print('collector sort control', hex(twin), 'different drift sort 0x3e59970')
        if h['status'] == 'qualified' or d == SORT:
            if frames[d]['lsda'] is not None:
                h['matched_unwind'] = unwind(t, owner, child, frames[d])
                check_cie(t, owner, child, frames[d])
            targets = linked(d, t.read(d, t.fde[d]-d), c.rows_for(child))
            print('nested', hex(d), *map(hex, targets))
            if d in (VALUE, VECTOR, DEQUE, SORT):
                if not (targets == {
                    VALUE: [FREE]*5,
                    VECTOR: [VALUE, FREE],
                    DEQUE: [0x24f9a60, FREE, FREE, RESUME],
                    SORT: [0x64df498, 0x64df480, 0x3e8a600, FREE, 0x64df498, 0x36cdb40, RESUME, PANIC],
                }[d]):
                    raise AssertionError()
        helpers[hex(d)] = h
    if not (len(helpers) == 7):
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
    print('qualified only at', hex(A), 'among', len(same), '428-byte FDEs in [0x2d90000,0x2dc0000)')
    print('rejected two shifts and 428 flips with destination checks')
    row = dict(start=A, end=t.fde[A], component='foundation', dependency=None, caller=hex(0x27fe5b0),
               call_site=hex(0x27fe876), symbol='SmallMap annotation '+NAME, rust_symbol=NAME,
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
