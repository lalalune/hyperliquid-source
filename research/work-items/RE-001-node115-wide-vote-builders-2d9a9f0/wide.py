"""RE-001 #3906. Distinguish wide vote constructors from their controls."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-map-builders-2da6f50'))
from maps import BCMP, FIXED, FREE, PANIC, RESUME, c, check_cie, controls, edge
from maps import fde_extents, helper, imported, lea, linked, objects, resolve, sha, unwind

UNIT, ACTION = 0x2d9a9f0, 0x2dacaf0
CASES = {
    UNIT: (356, 'UniqueKeyState', 0x64e8150, 0x36fa9f0,
           [0x23a0e80, 0x24d9600, 0x2325bc0, FREE, 0x64e8150, 0x2def720, PANIC,
            FREE, RESUME, 0x2df1bd0, RESUME, PANIC]),
    ACTION: (572, 'ValidatorL1VoteAction', 0x64e85b0, 0x36f7ba0,
             [0x2e46e50, 0x23114c0, 0x230e990, 0x23a0ce0, FREE, 0x24d3a60,
              0x26d24c0, 0x64e85b0, 0x2de7590, PANIC, 0x230e990, PANIC,
              0x22fea60, FREE, RESUME, PANIC, 0x2de1ca0, RESUME, PANIC]),
}
CALLS = {
    UNIT: [(0x27d57d0, 0x27d5960, 0x27d5857, 0x1dc94b0),
           (0x2799d90, 0x2799f20, 0x2799e34, 0x1dbd1f0),
           (0x27af260, 0x27af497, 0x27af34d, 0x1a24370),
           (0x27d4c80, 0x27d4e71, 0x27d4d87, 0x2649940),
           (0x27d6c70, 0x27d6e5d, 0x27d6d42, 0x194fc40)],
    ACTION: [(0x27c65a0, 0x27c690a, 0x27c66f9, 0x1c23560),
             (0x27abc30, 0x27abe31, 0x27abd36, 0x1dbac10),
             (0x27d8c40, 0x27d8ed3, 0x27d8ce1, 0x1de2bc0),
             (0x28023d0, 0x28026bc, 0x28024a0, 0x196bf00),
             (0x2803b80, 0x2803e65, 0x2803c68, 0x264f9b0)],
}


def paths(t):
    chain = [
        (0x1f48870, 0x1f48c11, 0x2d83530), (0x2d83530, 0x2d83621, 0x27d57d0),
        (0x2d83530, 0x2d83765, 0x2799d90), (0x1dc94b0, 0x1dc965f, 0x1f38bd0),
        (0x1f38bd0, 0x1f38f13, 0x2d97000), (0x2d97000, 0x2d97235, 0x27cc670),
        (0x27cc670, 0x27cc87e, 0x2d9b800), (0x1b8fc60, 0x1b90268, 0x19e68f0),
        (0x1ee5cf0, 0x1ee61ed, 0x2d60af0), (0x19e68f0, 0x19e6a25, 0x27c65a0),
        (0x19e68f0, 0x19e6ad3, 0x28023d0), (0x19e68f0, 0x19e6de8, 0x2803b80),
        (0x2d60af0, 0x2d60be1, 0x27d8c40), (0x27d8c40, 0x27d8e6f, 0x23114c0),
        (0x27d8c40, 0x27d8e82, 0x230e990), (0x28023d0, 0x280275f, 0x23114c0),
        (0x28023d0, 0x2802772, 0x230e990),
    ]
    for a, visitors in CALLS.items():
        for start, call, read, value in visitors:
            chain.extend([(start, call, a), (start, read, value)])
    for start, site, dst in chain:
        edge(t, start, site, dst)
        print(hex(start), hex(site), t.read(site, 5).hex(), hex(dst))
    fields = b'prune_bucket_guardat2activehcstruct ValidatorL1VoteTracker with 4 elements'
    for site in (0x1b90916, 0x1ee65e1):
        if not (t.read(lea(t, site), len(fields)) == fields):
            raise AssertionError()
    if not (t.read(lea(t, 0x27c668c), 21) == b'ValidatorL1VoteAction'):
        raise AssertionError()
    if not (t.read(0x27d5830, 7).hex() == '4969fe10010000'):
        raise AssertionError()
    if not (t.read(0x2802764, 14).hex() == '498dbeb00000004d8da630010000'):
        raise AssertionError()
    if not (t.read(0x28023ea, 7)[3:] == struct.pack('<I', (1<<20)//304)):
        raise AssertionError()
    if not (t.read(0x2dacb9c, 3).hex() == '4d85e4'):
        raise AssertionError()
    if not (t.read(0x2d9aa1e, 3).hex() == '4885f6'):
        raise AssertionError()


def equality(t, obj, fn):
    base = 0x2e46e50
    table = lea(t, 0x2e46e8b)
    if not (table == 0x616624):
        raise AssertionError()
    if not (linked(base, t.read(base, 449), c.rows_for(fn)) == [table, BCMP, BCMP, 0x2e46010]):
        raise AssertionError()
    if not ([s.name for _, _, s, _ in fn[2][1:3]] == ['bcmp', 'bcmp']):
        raise AssertionError()
    offset, k, sym, add = fn[2][0]
    if not ((offset, k, add) == (62, 2, -4)):
        raise AssertionError()
    idx = sym['st_shndx']
    if not (len(obj.bytes(idx)) == 28 and len(obj.relocs[idx]) == 7):
        raise AssertionError()
    for x in range(0, 28, 4):
        kind, destination, bias = obj.relocs[idx][x]
        if not (kind == 2 and destination['st_shndx'] == fn[3]):
            raise AssertionError()
        local = destination['st_value'] + bias - x - fn[4]
        target = table + struct.unpack('<i', t.read(table+x, 4))[0]
        if not (0 <= local < 449 and base + local == target):
            raise AssertionError()
        print('eq slot', x//4, hex(table+x), hex(target))


def run(root):
    t = c.Target()
    print('node115', c.SHA)
    imported(t)
    paths(t)
    frames = {f['start']: f for f in fde_extents.eh_frame_records(t.raw)[1]}
    index = objects(root/'10', 10)
    public = {s: entries[0] for s, entries in index.items() if len(entries) == 1}
    constructors = {name: pair for sym, pair in public.items() if 'from_unique_rows' in sym
                    for name in c.demangle([sym]) if name.endswith('::from_unique_rows')}
    if not (len(constructors) == 3):
        raise AssertionError()
    pool, rows = bytearray(), []
    for a, (size, key, slot, sort, expected) in CASES.items():
        [(name, (obj, fn))] = [(n, pair) for n, pair in constructors.items() if key in n]
        if not (frames[a]['end'] == t.fde[a] == a+size == a+len(fn[1])):
            raise AssertionError()
        code, rel = t.read(a, size), c.rows_for(fn)
        result = c.byte_progress.compare(fn[1], code, rel)
        if not (result['relocation_qualified'] and linked(a, code, rel) == expected):
            raise AssertionError()
        counts, bad, _ = c.operand_check(t, obj, fn, a)
        if not (not bad and t.rel[slot] == sort):
            raise AssertionError()
        eh = unwind(t, obj, fn, frames[a])
        eh['cie_hex'] = check_cie(t, obj, fn, frames[a])
        print(hex(a), hex(t.fde[a]), name, sha(fn[1]), sha(code))
        print('FDE', hex(eh['fde']), 'CFI', eh['cfi_hex'], 'LSDA', eh['lsda_hex'])
        print('raw', result['raw_equal_bytes'], 'outside', result['equal_non_relocation_bytes'])
        controls(t, a, code, fn[1], rel, expected)
        if a == UNIT:
            for twin in (0x3cc5650, 0x4db6240):
                data = t.read(twin, t.fde[twin]-twin)
                if not (c.byte_progress.compare(fn[1], data, rel)['relocation_qualified']):
                    raise AssertionError()
                other = linked(twin, data, rel)
                changes = [(r['offset'], hex(d)) for d, e, r in zip(other, expected, rel) if d != e]
                if not ([i for i, _ in changes] == [89, 136, 225, 280, 338]):
                    raise AssertionError()
                print('rejected twin', hex(twin), changes)
        else:
            [(_, control)] = [v for n, v in constructors.items() if 'L1Map<map_rows::action::VoteGlobalAction' in n]
            if not (len(control[1]) == size):
                raise AssertionError()
            diff = c.byte_progress.compare(control[1], code, c.rows_for(control))
            if not (diff['non_relocation_difference_offsets'] == [151, 453]):
                raise AssertionError()
            for off in (151, 453):
                if not (control[1][off] == 240 and code[off] == 176):
                    raise AssertionError()
            print('global control', sha(control[1]), diff)
        support = {}
        for dest, r, (x, k, sym, add) in zip(expected, rel, fn[2], strict=True):
            if not (k == (9 if dest in (FREE, PANIC, slot) else 4) and add == -4):
                raise AssertionError()
            r['destination'] = hex(dest)
            print(x, k, add, dest-a-x-4, hex(dest))
            if k == 9:
                r['pointee'] = hex(t.rel[dest])
            if dest in FIXED:
                if not (sym.name.endswith(FIXED[dest])):
                    raise AssertionError()
                r['symbol'] = FIXED[dest]
                continue
            target = sort if dest == slot else dest
            unit, child = resolve(obj, sym, public)
            role = c.demangle([child[0]])[0]
            r['symbol'] = role
            if not (key in role or (dest == 0x230e990 and 'EpochVote' in role)):
                raise AssertionError()
            h = helper(t, unit, child, target)
            if target in (0x230e990, 0x36f7ba0):
                if not (h['status'] == 'length'):
                    raise AssertionError()
            else:
                if not (h['status'] == 'qualified'):
                    raise AssertionError()
                h['destinations'] = list(map(hex, linked(target, t.read(target, len(child[1])), c.rows_for(child))))
                if frames[target]['lsda'] is not None:
                    h['unwind'] = unwind(t, unit, child, frames[target])
                    check_cie(t, unit, child, frames[target])
                if target == 0x2e46e50:
                    equality(t, unit, child)
            print(hex(target), role, h['status'], h['compiled'], h['linked'])
            if not (support.setdefault(hex(target), h) == h):
                raise AssertionError()
        caller, site, _, _ = CALLS[a][0]
        rows.append(dict(start=a, end=t.fde[a], component='foundation', dependency=None,
                         caller=hex(caller), call_site=hex(site), symbol='Wide vote layout '+name, rust_symbol=name,
                         offset=len(pool), body_sha256=sha(fn[1]), target_body_sha256=sha(code),
                         unwind=eh, comparison=result, raw_equal_bytes=result['raw_equal_bytes'],
                         operands=dict(counts), helpers=support, relocations=rel))
        pool.extend(fn[1])
    raw = sum(r['raw_equal_bytes'] for r in rows)
    print('total', len(pool), 'raw', raw, 'fields', sum(len(r['relocations']) for r in rows),
          'LSDA bytes', sum(len(r['unwind']['lsda_hex'])//2 for r in rows))
    doc = dict(target_sha256=c.SHA, crate='map_rows', windows_total=2, bytes_total=len(pool),
               raw_equal_bytes=raw, unique_bodies=2, windows=rows)
    return {'bodies.bin': bytes(pool), 'census.json': (json.dumps(doc, indent=2)+'\n').encode()}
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
            (HERE/file).write_bytes(data)
        else:
            if not ((HERE/file).read_bytes() == data):
                raise AssertionError()
