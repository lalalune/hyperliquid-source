"""Follow both L1Map drop roots through BTree cleanup and panic location data."""
import sys
import struct
from collections import defaultdict
from pathlib import Path

P = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(P/'l1map-cleanup-dispatch'))
from dispatch import u, OUT, pc, digest


def location(t, va, o, sym):
    j, x = o.place((2, sym, 0))
    raw = o.section(j)[x:x+24]
    at = t._offset('.data.rel.ro', va)
    native = t.data[at:at+24]
    assert raw == native and len(raw) == 24
    zero, size, line, col = struct.unpack('<QQII', raw)
    assert not zero and (line, col) in {(600, 48), (198, 39)}
    kind, idx, add = o.relocations(j)[x]
    assert kind == 1
    _, _, sec, base, _ = o.syms[idx]
    path = o.section(sec)[base+add:base+add+size]
    ptr = int(t.slots[va], 16)
    at = t._offset('.rodata', ptr)
    assert len(path) == size == 95 and path == t.data[at:at+size]
    assert path != t.data[at+1:at+1+size]
    print('location', hex(va), native.hex(), raw.hex(), j, x, sec, base+add,
          hex(ptr), path.decode(), line, col)
    return line


def compare(t, a, name, definition):
    o, s, x, n, path = definition
    f = t.frame(a)
    h = o.frame(s, x)
    b, fields = o.body(s, x, n)
    code = t.body(a, f['range'])
    assert len(code) == h['range'] == n == f['range']
    i, pos, end, (cie, _), _ = o._sites[s, x]
    print('function', hex(a), name, path, s, x, n)
    print('target', code.hex(), hex(f['cie_va']), t._record_bytes(f['cie_va']).hex(),
          hex(f['fde']), t._record_bytes(f['fde']).hex())
    print('object', b.hex(), cie.hex(), o.section(i)[pos:end].hex(), fields)
    assert not f['types'] and not h['types']
    assert u.differences(h, f) == (['cfa'] if n == 938 else [])
    assert u.same_code(b, fields, code) == (n == 139)
    print('comparison', u.cause(h, f), u.same_code(b, fields, code))
    if n == 139:
        assert f['lsda'] is None and fields == ((119, 4),)
        assert code[118] == 0xe8 and o.relocations(s)[x+119][::2] == (4, -4)
        child = pc(code, a, 119)
        assert (child, o.symbol(o.relocations(s)[x+119][1])) in pairs
        assert not u.same_code(b, fields, code[:-1])
        print('loop', hex(a+118), hex(child))
        return
    j, offset = o.place(o.relocations(i)[pos+17])
    at = t._offset('.gcc_except_table', f['lsda_va'])
    table = t.data[at:at+len(f['lsda'])]
    assert table == f['lsda'] == h['lsda'] == o.section(j)[offset:offset+len(table)]
    print('lsda', hex(f['lsda_va']), table.hex(), h['lsda'].hex(), f['sites'])
    assert 'lsda' in u.differences(dict(h, lsda=table[:-1]), f)
    first = {849: 832, 938: 908}[n]
    assert f['sites'][1] == (first, 13, n-2, 0)
    assert code[-2:] == b'\x0f\x0b'
    for k in range(1 + (n == 938)):
        start = first+15*k
        r = start+3
        assert code[start:r] == b'\x48\x8d\x3d' and code[r+4:r+6] == b'\xff\x15'
        assert b[start:r] == code[start:r] and b[r+4:r+6] == code[r+4:r+6]
        kind, sym, add = o.relocations(s)[x+r]
        assert (kind, add) == (2, -4)
        dest = pc(code, a, r)
        assert location(t, dest, o, sym) == (198 if k else 600)
        kind, sym, add = o.relocations(s)[x+r+6]
        assert (kind, add) == (9, -4) and o.symbol(sym).endswith('13unwrap_failed')
        got = pc(code, a, r+6)
        assert t.slots[got] == '0x1680c10'
        print('panic', hex(a+start), code[start:start+13].hex(), o.symbol(sym),
              hex(got), t.slots[got], 'covered', k == 0)


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('enable assertions')
    t = u.load_target()
    print(u.SHA256)
    log = (P/'l1map-drop-frames/drop.log').read_bytes()
    assert digest(log) == '822e4dc211c64fb3fd885292fc966dcba689e0b0e27dabfcdade46184f1144a6'
    pairs = []
    for line in log.decode().splitlines():
        if line.startswith('destination '):
            parent = int(line.split()[1], 16)
        if line.startswith('operand ') and 'btree' in line:
            _, r, name, ptr, dest = line.split()
            code = t.body(parent, t.frame(parent)['range'])
            assert code[int(r)-1] == 0xe8 and pc(code, parent, int(r)) == int(dest, 16)
            print('edge', hex(parent+int(r)-1), dest)
            pairs.append((int(dest, 16), name))
    assert len(set(pairs)) == len(pairs) == 6
    wanted = {name for _, name in pairs}
    idx = defaultdict(list)
    for path in sorted(OUT.glob('*.alt_state_decode*-*.rcgu.o.rcgu.o')):
        o = u.Object(path.read_bytes())
        for names, s, x, n in o.functions():
            for name in wanted.intersection(names):
                idx[name].append((o, s, x, n, path.name))
    for a, name in pairs:
        definition, = idx[name]
        compare(t, a, name, definition)
