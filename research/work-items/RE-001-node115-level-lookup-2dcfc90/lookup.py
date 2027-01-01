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
        assert ins[site] == ('call', hex(start))
        assert ins[site + 30] == ('mov', 'r9, rax')
        assert ins[site + 33] == ('call', hex(next_fn))
        ops = [op for pc, (op, arg) in ins.items() if site - 60 <= pc < site]
        assert 'neg' in ops and 'cmovne' in ops and 'shl' in ops
        assert t.read(site-60, 60).count(bytes.fromhex('4889c248f7da84c9480f45d0')) == 1
        assert t.read(site-60, 60).count(bytes.fromhex('0fb6f9c1e705')) == 1
        print(hex(owner), hex(site), hex(start), hex(next_fn), t.read(site-56, 94).hex())


    for addr, store in [(0x25da3e0, 0x25da513), (0x5192060, 0x519219b)]:
        # Follow the incoming pointer through the normal size-change path.
        ops = {pc: (op, arg) for pc, _, op, arg in md.disasm_lite(
            t.read(addr, t.fde[addr] - addr), addr)}
        assert ops[addr+0x21] == ('mov', 'rbx, r9')
        assert ops[addr+0x104] == ('test', 'rbx, rbx')
        assert ops[addr+0x107][0] == 'je'
        assert ops[addr+0x109] == ('mov', 'r15, qword ptr [rbx + 0x70]')
        assert ops[addr+0x10d] == ('sub', 'r15, r13')
        assert ops[store-5] == ('add', 'rax, r14')
        assert ops[store] == ('mov', 'qword ptr [rbx + 0x70], rax')
        print('consumer', hex(addr), t.read(addr+0x21, 3).hex(),
              hex(addr+0x104), t.read(addr+0x104, store-addr-0x100).hex())


def compare(t, frames, obj, fn, a, expected):
    source = fn[1]
    n = len(source)
    assert a+n == frames[a]['end'] == t.fde[a]
    body = t.read(a, n)
    fields = c.rows_for(fn)
    diff = c.byte_progress.compare(source, body, fields)
    assert diff['relocation_qualified'] and linked(a, body, fields) == expected
    counts, bad, _ = c.operand_check(t, obj, fn, a)
    assert not bad
    name = c.demangle([fn[0]])[0]
    print(hex(a), hex(a+n), name, sha(source), sha(body), diff)
    print(hex(a), body.hex())
    for dest, field, (x, kind, sym, add) in zip(expected, fields, fn[2], strict=True):
        assert (x, kind, add) == (167, 4, -4)
        assert source[x-1:x+4] == bytes.fromhex('e800000000')
        field.update(destination=hex(dest), symbol=c.demangle([sym.name])[0])
        print('PLT32', x, add, hex(dest))
    eh = frame(t, obj, fn, frames[a])
    assert eh['extra_source_nops'] == 0

    def accept(addr, data):
        return (c.byte_progress.compare(source, data, fields)['relocation_qualified']
                and linked(addr, data, fields) == expected)

    for delta in (-1, 1):
        assert not accept(a+delta, t.read(a+delta, n))
    for i in range(n):
        changed = bytearray(body)
        changed[i] ^= 1
        assert not accept(a, changed)
    hits = [va for va in t.bylen[n] if c.byte_progress.compare(
        source, t.read(va, n), fields)['relocation_qualified']]
    assert sorted(hits) == sorted(ROOTS if expected else ROOTS.values())
    print('same-length FDEs', len(t.bylen[n]), 'qualified', list(map(hex, hits)),
          'rejected shifts and flips', n)
    if expected:
        assert [va for va in hits if accept(va, t.read(va, n))] == [a]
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
        assert path.with_suffix('.thin-lto-after-pm.bc').stat().st_size
        obj = c.Obj(path)
        for f in obj.funcs:
            assert f[0] not in models
            models[f[0]] = (obj, f)

    def probe(label):
        [(obj, f)] = [pair for s, pair in models.items() if s.endswith(label)]
        print(label, len(f[1]), sha(f[1]))
        return obj, f

    assert len(probe('unsigned')[1][1]) == 245
    assert len(probe('narrow')[1][1]) == 222
    unit, fn = probe('lookup_mut')
    _, other = probe('lookup')
    assert len(fn[1]) == 261 and fn[1] == other[1]
    children = []
    for parent in (fn, other):
        [(x, kind, sym, add)] = parent[2]
        assert (x, kind, add) == (167, 4, -4) and 'binary_search_by' in sym.name
        children.append(models[sym.name])
    child, search = children[0]
    assert search[1] == children[1][1][1] and len(search[1]) == 357
    assert not search[2] and not children[1][1][2]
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
    return {'bodies.bin': fn[1], 'census.json': (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('root', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    assert __debug__
    for file, data in run(args.root).items():
        print(file, sha(data))
        if args.write:
            (HERE/file).write_bytes(data)
        else:
            assert (HERE/file).read_bytes() == data
