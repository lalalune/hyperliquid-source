"""RE-001 #3906. Signed price lookup in both node #115 level maps."""
import argparse
import json
from pathlib import Path
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-vote-membership-2d9a900'))
from search import c, edge, fde_extents, frame, linked, sha

ROOTS = {0x2dcfc90: 0x24c8ac0, 0x4de3c00: 0x57f3ce0}
# Lookup, caller, site, consumer of the return pointer.
CALLS = [
    (0x2dcfc90, 0x23ebea0, 0x23ef98e, 0x25da3e0),
    (0x4de3c00, 0x5901dd0, 0x5904fe8, 0x5192060),
    (0x4de3c00, 0x5909b30, 0x590cd48, 0x5192060),
]


def callers(t):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    print('capstone', capstone.__version__)
    for start, owner, site, next_fn in CALLS:
        ins = {pc: (op, arg) for pc, _, op, arg in md.disasm_lite(
            t.read(owner, t.fde[owner] - owner), owner)}
        edge(t, owner, site, start)
        edge(t, owner, site + 33, next_fn)
        if not (ins[site] == ('call', hex(start))):
            raise AssertionError()
        if not (ins[site + 30] == ('mov', 'r9, rax')):
            raise AssertionError()
        if not (ins[site + 33] == ('call', hex(next_fn))):
            raise AssertionError()
        ops = [op for pc, (op, arg) in ins.items() if site - 60 <= pc < site]
        if not ('neg' in ops and 'cmovne' in ops and 'shl' in ops):
            raise AssertionError()
        if not (t.read(site-60, 60).count(bytes.fromhex('4889c248f7da84c9480f45d0')) == 1):
            raise AssertionError()
        if not (t.read(site-60, 60).count(bytes.fromhex('0fb6f9c1e705')) == 1):
            raise AssertionError()
        print(hex(owner), hex(site), hex(start), hex(next_fn), t.read(site-56, 94).hex())


    for addr, store in [(0x25da3e0, 0x25da513), (0x5192060, 0x519219b)]:
        # Follow the incoming pointer through the normal size-change path.
        ops = {pc: (op, arg) for pc, _, op, arg in md.disasm_lite(
            t.read(addr, t.fde[addr] - addr), addr)}
        if not (ops[addr+0x21] == ('mov', 'rbx, r9')):
            raise AssertionError()
        if not (ops[addr+0x104] == ('test', 'rbx, rbx')):
            raise AssertionError()
        if not (ops[addr+0x107][0] == 'je'):
            raise AssertionError()
        if not (ops[addr+0x109] == ('mov', 'r15, qword ptr [rbx + 0x70]')):
            raise AssertionError()
        if not (ops[addr+0x10d] == ('sub', 'r15, r13')):
            raise AssertionError()
        if not (ops[store-5] == ('add', 'rax, r14')):
            raise AssertionError()
        if not (ops[store] == ('mov', 'qword ptr [rbx + 0x70], rax')):
            raise AssertionError()
        print('consumer', hex(addr), t.read(addr+0x21, 3).hex(),
              hex(addr+0x104), t.read(addr+0x104, store-addr-0x100).hex())


def compare(t, frames, obj, fn, a, expected):
    source = fn[1]
    n = len(source)
    if not (a+n == frames[a]['end'] == t.fde[a]):
        raise AssertionError()
    body = t.read(a, n)
    fields = c.rows_for(fn)
    diff = c.byte_progress.compare(source, body, fields)
    if not (diff['relocation_qualified'] and linked(a, body, fields) == expected):
        raise AssertionError()
    counts, bad, _ = c.operand_check(t, obj, fn, a)
    if not (not bad):
        raise AssertionError()
    name = c.demangle([fn[0]])[0]
    print(hex(a), hex(a+n), name, sha(source), sha(body), diff)
    print(hex(a), body.hex())
    for dest, field, (x, kind, sym, add) in zip(expected, fields, fn[2], strict=True):
        if not ((x, kind, add) == (167, 4, -4)):
            raise AssertionError()
        if not (source[x-1:x+4] == bytes.fromhex('e800000000')):
            raise AssertionError()
        field.update(destination=hex(dest), symbol=c.demangle([sym.name])[0])
        print('PLT32', x, add, hex(dest))
    eh = frame(t, obj, fn, frames[a])
    if not (eh['extra_source_nops'] == 0):
        raise AssertionError()

    def accept(addr, data):
        return (c.byte_progress.compare(source, data, fields)['relocation_qualified']
                and linked(addr, data, fields) == expected)

    for delta in (-1, 1):
        if not (not accept(a+delta, t.read(a+delta, n))):
            raise AssertionError()
    for i in range(n):
        changed = bytearray(body)
        changed[i] ^= 1
        if not (not accept(a, changed)):
            raise AssertionError()
    hits = [va for va in t.bylen[n] if c.byte_progress.compare(
        source, t.read(va, n), fields)['relocation_qualified']]
    if not (sorted(hits) == sorted(ROOTS if expected else ROOTS.values())):
        raise AssertionError()
    print('same-length FDEs', len(t.bylen[n]), 'qualified', list(map(hex, hits)),
          'rejected shifts and flips', n)
    if expected:
        if not ([va for va in hits if accept(va, t.read(va, n))] == [a]):
            raise AssertionError()
    return dict(start=a, end=a+n, rust_symbol=name, comparison=diff,
                raw_equal_bytes=diff['raw_equal_bytes'], operands=dict(counts),
                body_sha256=sha(source), target_body_sha256=sha(body),
                relocations=fields, unwind=eh)


def run(root):
    t = c.Target()
    print('node115', c.SHA)
    callers(t)
    frames = {r['start']: r for r in fde_extents.eh_frame_records(t.raw)[1]}
    models = {}
    for path in sorted(root.glob('level.*.rcgu.o')):
        if not (path.with_suffix('.thin-lto-after-pm.bc').stat().st_size):
            raise AssertionError()
        obj = c.Obj(path)
        for f in obj.funcs:
            if not (f[0] not in models):
                raise AssertionError()
            models[f[0]] = (obj, f)

    def probe(label):
        [(obj, f)] = [pair for s, pair in models.items() if s.endswith(label)]
        print(label, len(f[1]), sha(f[1]))
        return obj, f

    if not (len(probe('unsigned')[1][1]) == 245):
        raise AssertionError()
    if not (len(probe('narrow')[1][1]) == 222):
        raise AssertionError()
    unit, fn = probe('lookup_mut')
    _, other = probe('lookup')
    if not (len(fn[1]) == 261 and fn[1] == other[1]):
        raise AssertionError()
    children = []
    for parent in (fn, other):
        [(x, kind, sym, add)] = parent[2]
        if not ((x, kind, add) == (167, 4, -4) and 'binary_search_by' in sym.name):
            raise AssertionError()
        children.append(models[sym.name])
    child, search = children[0]
    if not (search[1] == children[1][1][1] and len(search[1]) == 357):
        raise AssertionError()
    if not (not search[2] and not children[1][1][2]):
        raise AssertionError()
    rows = []
    for a, dest in ROOTS.items():
        helper = compare(t, frames, child, search, dest, [])
        row = compare(t, frames, unit, fn, a, [dest])
        row.update(component='foundation', dependency=None, offset=0, helper=helper,
                   callers=[hex(site) for target, _, site, _ in CALLS if target == a],
                   symbol='L1Map mutable signed price lookup with a 128-byte level value')
        rows.append(row)
    doc = dict(target_sha256=c.SHA, crate='level', windows_total=len(rows),
               bytes_total=sum(r['end']-r['start'] for r in rows),
               raw_equal_bytes=sum(r['raw_equal_bytes'] for r in rows),
               unique_bodies=1, windows=rows)
    return {'bodies.bin': fn[1], 'census.json': (json.dumps(doc, indent=2)+'\n').encode()}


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
