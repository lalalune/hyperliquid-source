"""RE-001 #3906. Verify full JSON tuple seeds and both ownership paths."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, 'tools')
sys.path.insert(0, 'research/work-items/RE-001-node115-foundation-json-time')
from replay import census, digest, eh_frame_records, rebuild, unwind

# Monomorphization, visitor, map helper, collector, wire reader, conversion,
# payload drop, Result drop and Expected vtable.
PLAN = {
    0x3f5da90: ('SpotMarket', 0x37ad5a0, 0x3f48840, 0x3cc39c0, 0x403fd60,
                0x3877250, 0x3f1d1d0, 0x3f2c070, 0x647c8b0),
    0x3f66eb0: ('Proposal', 0x376a720, None, 0x3cba660, 0x4009ad0,
                None, 0x3f3df20, 0x3f283a0, 0x647cb10),
    0x3f75850: ('PerpMarket', 0x379c0a0, 0x3f48940, 0x3cb2d50, 0x4018390,
                0x3877390, 0x3f1d100, 0x3f2bff0, 0x647c5d0),
    0x3f76870: ('UniqueKeyState', 0x376f630, None, 0x3cc5650, 0x405be20,
                None, 0x3f30760, 0x3f366a0, 0x647c450),
}
GOT = {
    0x64df4a0: (0x635de30, '_rjem_sdallocx'),
    0x64df520: (0x1681da0, 'panic_const_add_overflow'),
    0x64df848: (0x1681e40, 'panic_const_sub_overflow'),
    0x64df4c0: (0x1680cab, 'panic_in_cleanup'),
}
MISMATCH = {0x3d8e910: (45, 4365), 0x3d85960: (1049, 748), 0x405be20: (3704, 3669), 0x3ef1a90: (207, 102), 0x403fd60: (7307, 7422), 0x4018390: (7307, 7422),
            0x3877250: (736, 317), 0x3877390: (736, 317)}


def bindings(a, data, fields):
    return [a+x+4+struct.unpack_from('<i', data, x)[0] for x, *_ in fields]


def call(t, start, off, to):
    pc = start+off
    assert pc+5 <= t.fde[start] and to in t.fde
    assert t.read(pc, 5) == b'\xe8'+struct.pack('<i', to-pc-5)
    print(hex(pc), t.read(pc, 5).hex(), hex(to))


def seed(objects, tag):
    hit, = [(obj, f) for obj in objects for f in obj.funcs
            if 'next_element_seed' in f[0] and tag in f[0] and 'StrRead' in f[0]
            and ('Market' not in tag or 'CurrentState' in f[0])]
    return hit


def reference(obj, sym):
    return sym.name or obj.sections[sym['st_shndx']].name.removeprefix('.text.')


def helper(t, objects, obj, sym, dest):
    name = reference(obj, sym)
    (owner, fn), = [(o, f) for o in (objects if sym.name else [obj]) for f in o.funcs if f[0] == name]
    n = t.fde[dest]-dest
    body = fn[1]
    if dest in MISMATCH:
        assert (len(body), n) == MISMATCH[dest]
        print('miss', hex(dest), len(body), n, digest(body))
        return
    code = t.read(dest, n)
    assert len(body) == n
    stats = census.byte_progress.compare(body, code, census.rows_for(fn))
    assert stats['relocation_qualified']
    print('qualified', hex(dest), stats['raw_equal_bytes'], n, digest(body))
    return owner, fn, bindings(dest, code, fn[2])


def data(t, objects, obj, sym, dest, vt):
    j, pos, _ = obj.referent(sym, 0)
    assert not pos
    b = obj.bytes(j)
    if dest == vt:
        assert b == t.read(vt, 32) == struct.pack('<4Q', 0, 0, 1, 0)
        assert list(obj.relocs[j]) == [24] == [x for x in range(32) if vt+x in t.rel]
        k, fmt, add = obj.relocs[j][24]
        if vt in (0x647e538, 0x647df38):
            method, literal, text, role = 0x38db620, 0x7a03c9, b'a sequence', 'VecVisitor'
        else:
            method, literal, text, role = 0x38db600, 0x7a0390, b'a tuple of size 2', 'TupleVisitor'
        assert (k, add, t.rel[vt+24]) == (1, 0, method)
        assert role in fmt.name and 'Expected3fmt' in fmt.name
        owner, fn, targets = helper(t, objects, obj, fmt, method)
        assert targets == [literal]
        assert not census.operand_check(t, owner, fn, method)[1]
        assert t.read(literal, len(text)) == text
        return
    path, line, target_line, col = {
        0x647dd08: (b'/src/read.rs', 597, 570, 9),
        0x647de00: (b'/src/de.rs', 1750, 1750, 17),
    }[dest]
    ptr, n, l, c = struct.unpack('<QQII', b)
    assert (ptr, l, c) == (0, line, col)
    zero, size, l, c = struct.unpack('<QQII', t.read(dest, 24))
    assert (zero, l, c) == (0, target_line, col)
    k, text, add = obj.relocs[j][0]
    assert k == 1
    i, start, _ = obj.referent(text, add)
    assert obj.bytes(i)[start:start+n].endswith(path)
    assert t.read(t.rel[dest], size).endswith(b'/serde_json'+path)
    print(path, n, line, size, target_line, col)


def load(dirs, pattern='book.book.*.rcgu.o'):
    src, repeat, control = dirs
    objects = []
    paths = sorted(src.glob(pattern))
    assert len(paths) == 16
    for p in paths:
        q = repeat / p.name
        assert not p.samefile(q) and p.read_bytes() == q.read_bytes()
        print('equal', p.name, digest(p.read_bytes()))
        objects.append(census.Obj(p))
    negative = [census.Obj(p) for p in control.glob(pattern)]
    return objects, negative


def vector(t, frames, dirs, offset, delayed=False):
    if delayed:
        a, parent, site = 0x3fbe210, 0x3743b70, 0x14a
        visitor, size, vt, tag = 0x38aeb70, 560, 0x647df38, 'DelayedAction'
        tx, result = 0x3d8e910, 0x3f25630
    else:
        a, parent, site = 0x3fc6850, 0x375d140, 0x17f
        visitor, size, vt, tag = 0x38afc60, 509, 0x647e538, 'TransactionSigned'
        tx, result = 0x3d85960, 0x3f2c9e0
    call(t, parent, site, a)
    objects, negative = load(dirs, 'vector.vector.*.rcgu.o')
    code = t.read(a, t.fde[a]-a)
    assert len(code) == 711
    for group in [negative, objects]:
        (obj, fn), = [(o, f) for o in group for f in o.funcs if 'deserialize_seq' in f[0]
                   and 'VecVisitor' in f[0] and tag in f[0] and (delayed or '4Time' in f[0])]
        name, body, fields, _, _ = fn
        if delayed and group is negative:
            assert len(body) == 727
            print('external drop control', len(body), digest(body))
            continue
        rels = census.rows_for(fn)
        for r in rels:
            del r['symbol']
        stats = census.byte_progress.compare(body, code, rels)
        print(hex(a), digest(body), stats['raw_equal_bytes'], stats['non_relocation_difference_offsets'])
        assert stats['relocation_qualified'] == (group is objects)
        print('drop argument', body[0x15f:0x166].hex(), code[0x15f:0x166].hex())
    assert not census.operand_check(t, obj, fn, a)[1]
    table = unwind(t, frames[a], obj, fn)
    resume, free, cleanup = 0x63f0a50, 0x64df4a0, 0x64df4c0
    io = 0x3f38b20
    dests = [0x3ef1a90, visitor, 0x3ef3560, free, tx, free, io, free, 0x4671240,
             vt, 0x3ef2ab0, 0x647dd08, 0x64df520, 0x647de00, 0x64df848,
             0x647de00, 0x64df520, free, resume, result, result, cleanup, tx, resume,
             free, resume, cleanup]
    assert bindings(a, code, fields) == dests
    names = []
    for (off, kind, sym, add), dest in zip(fields, dests, strict=True):
        label = reference(obj, sym)
        names.append(label)
        assert add == -4 and body[off:off+4] == bytes(4)
        if kind == 9:
            va, role = GOT[dest]
            assert t.rel[dest] == va in t.fde and role in label
        elif kind == 2:
            data(t, objects, obj, sym, dest, vt)
        else:
            assert kind == 4
            if dest == resume:
                assert label == '_Unwind_Resume'
            elif dest == visitor:
                assert 'visit_seq' in label and tag in label and (delayed or '4Time' in label)
                child, = [f for o in objects for f in o.funcs if f[0] == label]
                assert len(child[1]) == t.fde[dest]-dest == size
                cmp = census.byte_progress.compare(child[1], t.read(dest, size), census.rows_for(child))
                assert not cmp['relocation_qualified']
                print('visitor miss', digest(child[1]), cmp['non_relocation_difference_offsets'])
            else:
                hit = helper(t, objects, obj, sym, dest)
                if dest == result:
                    owner, drop, targets = hit
                    assert targets == [free, tx, io, free, tx, free, resume, cleanup]
                    assert reference(owner, drop[2][1][2]) == names[4]
                if dest == tx:
                    assert ('6Action' in label and 'Drop4drop' in label) if delayed else (tag in label and '4Time' not in label)
        bad = bytearray(code)
        bad[off] ^= 1
        assert census.byte_progress.compare(body, bad, rels)['relocation_qualified']
        assert bindings(a, bad, fields) != dests
    for bad in (t.read(a+1, len(body)), bytes([code[0]^1])+code[1:]):
        assert not census.byte_progress.compare(body, bad, rels)['relocation_qualified']
    return body, dict(**frames[a], component='foundation', dependency='vendored-crates',
                      symbol=census.demangle([name])[0], mangled=name, offset=offset,
                      relocations=rels, names=names, caller=parent, site=parent+site,
                      exception_table=table, bindings=dests, body_sha256=digest(body),
                      target_body_sha256=digest(code), **stats)


def compare(t, frames, dirs):
    primary = load(dirs[:3])
    votes = load(dirs[3:6])
    imported = rebuild.Target()
    assert imported.plt_import(0x63f0a50) == '_Unwind_Resume'
    assert imported.imports[0x64df508] == 'memcpy'
    rows, pool, twins = [], b'', []
    for a, (tag, parent, mp, collector, reader, conv, payload, result, vt) in PLAN.items():
        vote = tag == 'UniqueKeyState'
        objects, negative = votes if vote else primary
        obj, fn = seed(objects, tag)
        short_obj, short = seed(negative, tag)
        name, body, fields, _, _ = fn
        n = t.fde[a]-a
        code = t.read(a, n)
        print(hex(a), tag, len(short[1]), digest(short[1]), n)
        assert len(short[1]) == (1285 if mp else 966 if vote else 1279)
        assert any('ErrorCode' in reference(short_obj, s) for _, _, s, _ in short[2])
        assert len(body) == n
        assert not census.operand_check(t, obj, fn, a)[1]
        table = unwind(t, frames[a], obj, fn)
        x, e, free, resume = 0x3f4cb30, 0x3ef1a90, 0x64df4a0, 0x63f0a50
        dests = [x, e, x, 0x3fd2750 if vote else 0x3fd1e90]
        if mp:
            dests += [0x3ef3560, x, reader, conv]
            call(t, mp, 0x96, reader)
            call(t, mp, 0xce, conv)
            call(t, parent, 0x22e, collector)
            _, value = seed_map(objects, tag)
            assert value[2][1][2].name == fields[6][2].name
            assert value[2][2][2].name == fields[7][2].name
            assert census.byte_progress.compare(value[1], t.read(mp, t.fde[mp]-mp),
                                                  census.rows_for(value))['relocation_qualified']
            twins.append((body, dests))
        elif vote:
            copy = 0x64df508
            dests += [x, reader, copy, copy, 0x3ef3560, copy, copy]
            call(t, parent, 0x190, collector)
        else:
            dests += [x, reader, 0x3ef3560, 0x64df508]
            assert 'L1TxHash' in name
            call(t, parent, 0x275, collector)
        dests += [free, payload, vt, 0x45a8f80, 0x3f38b20, free, 0x4671240, vt]
        if not mp:
            dests += [0x45a8f80]
        dests += [vt, 0x3ef2ab0, 0x647dd08, 0x64df520, 0x647de00, 0x64df848, 0x647de00,
                  0x64df520, free, resume, result, result, resume, 0x64df4c0]
        site = 0xe1 if mp else 0x87 if vote else 0xa5
        call(t, parent, site, a)
        assert bindings(a, code, fields) == dests
        names, seen = [], {}
        for (off, kind, sym, add), dest in zip(fields, dests, strict=True):
            assert add == -4 and body[off:off+4] == bytes(4)
            label = reference(obj, sym)
            names.append(label)
            assert seen.setdefault(label, dest) == dest
            if kind == 2:
                data(t, objects, obj, sym, dest, vt)
            elif kind == 9:
                if dest == 0x64df508:
                    assert label == 'memcpy'
                else:
                    va, role = GOT[dest]
                    assert t.rel[dest] == va in t.fde and role in label
            else:
                assert kind == 4
                if dest == resume:
                    assert label == '_Unwind_Resume'
                    continue
                hit = helper(t, objects, obj, sym, dest)
                if dest == result:
                    owner, drop, targets = hit
                    assert targets == [free, payload, 0x3f38b20, free, free, resume]
                    assert reference(owner, drop[2][1][2]) == names[12 if vote else 9]
                    assert reference(owner, drop[2][2][2]) == names[15 if vote else 12]
                if dest == payload:
                    if mp:
                        tail = 0x3f28d50 if tag == 'SpotMarket' else 0x3f28ce0
                        assert hit[2] == [0x392f8e0, free, 0x39337c0, 0x458bc60, free,
                                          free, resume, free, tail, resume, 0x64df4c0]
                    elif vote:
                        assert hit[2] == [0x3f3ee20, 0x3933320, 0x45909b0, free, free,
                                          resume, 0x3f332f0, resume, 0x64df4c0]
                    else:
                        assert hit[2] == [free, free, free, 0x3908d80]
        rels = census.rows_for(fn)
        for r in rels:
            del r['symbol']
        stats = census.byte_progress.compare(body, code, rels)
        assert stats['relocation_qualified']
        for off, *_ in fields:
            bad = bytearray(code)
            bad[off] ^= 1
            assert census.byte_progress.compare(body, bad, rels)['relocation_qualified']
            assert bindings(a, bad, fields) != dests
        for bad in (t.read(a+1, n), bytes([code[0]^1])+code[1:]):
            assert not census.byte_progress.compare(body, bad, rels)['relocation_qualified']
        print(hex(a), stats['raw_equal_bytes'], stats['equal_non_relocation_bytes'], len(fields))
        rows.append(dict(**frames[a], component='foundation', dependency='vendored-crates',
                         symbol=census.demangle([name])[0], mangled=name, offset=len(pool),
                         relocations=rels, names=names, caller=parent, site=parent+site,
                         exception_table=table, bindings=dests, body_sha256=digest(body),
                         target_body_sha256=digest(code), **stats))
        pool += body
    (one, left), (two, right) = twins
    assert one == two and [i for i in range(len(left)) if left[i] != right[i]] == [6, 7, 9, 10, 15, 16, 26, 27]
    objects, negative = primary
    for group, length in [(objects, 1160), (negative, 1117)]:
        _, f = seed(group, 'MultiSigSigners')
        assert len(f[1]) == length
        print('signer control', length, digest(f[1]))
    _, signer = seed(objects, 'MultiSigSigners')
    assert t.fde[0x3f712c0] == 0x3f712c0 + 1160
    assert census.byte_progress.compare(signer[1], t.read(0x3f712c0, 1160),
                                         census.rows_for(signer))['relocation_qualified']
    for group, delayed in [(dirs[9:], True), (dirs[6:9], False)]:
        extra, row = vector(t, frames, group, len(pool), delayed)
        pool += extra
        rows.append(row)
    return pool, rows


def seed_map(objects, tag):
    match, = [(o, f) for o in objects for f in o.funcs if tag in f[0] and 'next_value_seed' in f[0]
              and 'CurrentState' in f[0] and 'StrRead' in f[0]]
    return match


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=12, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    assert __debug__ and len({p.resolve() for p in args.dirs}) == 12
    t = census.Target()
    print('node115', digest(t.raw))
    frames = {r['start']: r for r in eh_frame_records(t.raw)[1] if r["start"] in {*PLAN, 0x3fbe210, 0x3fc6850}}
    pool, rows = compare(t, frames, args.dirs)
    doc = dict(target_sha256=census.SHA, windows_total=len(rows), bytes_total=len(pool),
               raw_equal_bytes=sum(r['raw_equal_bytes'] for r in rows), windows=rows)
    for name, data in [('bodies.bin', pool), ('census.json', json.dumps(doc, indent=2, sort_keys=True).encode()+b'\n')]:
        if args.write:
            (HERE / name).write_bytes(data)
        assert (HERE / name).read_bytes() == data
        print(name, digest(data))
    census.HERE = HERE
    census.verify()
    print('verified both builds, CFI, LSDA, negative build, shifts, bit flips and displacement mutations')
