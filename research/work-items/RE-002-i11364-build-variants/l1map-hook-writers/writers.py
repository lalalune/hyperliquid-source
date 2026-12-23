"""Static comparison of default_hook, its writers and nested landing pads."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent/'l1map-hook-guard'))
from guard import Trace, u, pc


def special(tr, a, q):
    """Check the three bodies with trailing immediates or GOTTPOFF rewrites."""
    t = tr.t
    o, s, x, n = tr.defs[q]
    c = t.body(a, n)
    b, fields = o.body(s, x, n)
    h, f = o.frame(s, x), t.frame(a)
    assert n == f['range'] and not u.differences(h, f)
    assert u.same_code(b, fields, c) and o.relaxed(s, x, b, c)
    assert not u.same_code(b, fields, c[:-1])
    i, pos, end, (cie, _), _ = o._sites[s, x]
    print('match', hex(a), q, s, x, n, fields)
    print('object', b.hex(), cie.hex(), o.section(i)[pos:end].hex(), h['lsda'])
    print('target', c.hex(), hex(f['cie_va']), t._record_bytes(f['cie_va']).hex(),
          hex(f['fde']), t._record_bytes(f['fde']).hex(), f['lsda_va'], f['lsda'],
          f['sites'], f['filters'], f['personality'])
    tr.total += n
    tr.tables += 1
    assert f['lsda']
    for j in range(len(h['lsda'])):
        bad = bytearray(h['lsda'])
        bad[j] ^= 1
        assert 'lsda' in u.differences(dict(h, lsda=bad), f)
    for j in range(n):
        if all(not r <= j < r+w for r, w in fields):
            tr.fixed += 1
            assert not u.same_code(b, fields, c[:j]+bytes([c[j]^1])+c[j+1:])
    edges = {}
    for at, (k, y, d) in sorted(o.relocations(s).items()):
        r = at-x
        assert (r-3, 7) in fields if k == 22 else (r, 4) in fields
        if k in (22, 23):
            ptr = int.from_bytes(c[r:r+4], 'little', signed=True)
            if k == 22:
                assert d == -4 and c[r-3:r-1].hex() == '48c7'
                bad = c[:r-2]+b'\x90'+c[r-1:]
                assert not o.relaxed(s, x, b, bad)
            dest = ptr if k == 22 else ptr-d
        else:
            assert k in (2, 4, 9) and d in (-4, -5)
            ptr = pc(c, a, r)-4-d
            dest = int(t.slots[ptr], 16) if k == 9 and ptr in t.slots else ptr
        edges[r] = dest, o.symbol(y)
        print('rel', r, k, d, o.symbol(y), hex(ptr), hex(dest))
    assert len(edges) == len(fields)
    tr.done[a] = q, c, edges
    return edges


def run():
    tr = Trace()
    t = tr.t
    a = 0x5c9b059
    hook = t.body(0x5c9b316, 476)
    assert t.slots[pc(hook, 0x5c9b316, 145)] == hex(a)
    q, = [k for k in tr.defs if k.endswith('12default_hook')]
    o, s, x, _ = tr.defs[q]
    c, e = tr.bind(a, q)
    calls = tr.calls(a)
    assert e[137] == e[212] and e[224] == e[327] and e[270] == e[343]
    assert e[104] == e[233] and e[351] == (0x63f0a50, '_Unwind_Resume')
    assert calls[136] == (0, 0)
    assert [(r, v) for r, v in calls.items() if v and v[0]] == [(211, (316, 0))]
    for r in (73, 224, 270, 292, 303):
        tr.bind(*e[r])
    cap = special(tr, *e[104])
    assert cap[22] == cap[32] and cap[82] == cap[184] == e[270]
    assert cap[46] == cap[109] == cap[130] == cap[140] == cap[149]
    assert cap[109][0] == -1152
    inner = special(tr, *e[137])
    assert inner[307] == inner[338] and inner[312] == inner[343]
    assert inner[85] == inner[120] and inner[351] == e[351]
    tr.bind(*inner[312])
    special(tr, *inner[85])
    writer = e[137][0]
    calls = tr.calls(writer)
    body = tr.done[writer][1]
    assert body[15:18].hex() == '4989d7'
    for load, call in ((148, 187), (203, 242), (285, 285)):
        assert body[load:load+4].hex() == ('41ff5748' if load == call else '498b4748')
        assert calls[call] == (329, 0)
    assert calls[311] == calls[342] == (0, 0)
    for r, size, align in ((124, 0, 1), (203, 24, 8)):
        v = e[r][0]
        j, z = o.place((2, o.relocations(s)[x+r][1], 0))
        raw = o.section(j)
        off = t._offset('.data.rel.ro', v)
        assert not z and len(raw) == 80 and raw == t.data[off:off+80]
        assert raw != t.data[off+1:off+81]
        assert raw[8:24] == size.to_bytes(8, 'little')+align.to_bytes(8, 'little')
        print('table', hex(v), j, raw.hex())
        rel = o.relocations(j)
        assert set(rel) == set(range(24, 80, 8)) | ({0} if size else set())
        assert {i for i in range(80) if v+i in t.slots} == set(rel)
        for i, (k, y, d) in sorted(rel.items()):
            assert (k, d) == (1, 0)
            p = int(t.slots[v+i], 16)
            print('slot', hex(v+i), hex(p), o.symbol(y))
            tr.bind(p, o.symbol(y))
            if i == 72:
                assert '9write_fmt' in o.symbol(y)
                pads = tr.calls(p)
                assert pads[44] == pads[84] == (116, 0)
                assert pads[100] == (0, 0) and pads[129] == (142, 1)
                assert t.frame(p)['filters'] == {1: (-1,)}
    left, right = (tr.done[p][2] for p in (0x5cad560, 0x5caca20))
    assert set(left) == set(right) and left[36] != right[36]
    assert all(left[r] == right[r] for r in left if r != 36)
    assert left[101] == left[130] and left[138] == e[351]
    for r in (101, 144, 86, 46):
        tr.bind(*left[r])
    # Keep the build-dependent near match outside every positive count.
    p, name = e[42]
    obj, j, z, n = tr.defs[name]
    b, fields = obj.body(j, z, n)
    target = t.body(p, n)
    assert not u.differences(obj.frame(j, z), t.frame(p))
    diff = [(i, b[i], target[i]) for i in range(n) if b[i] != target[i]
            and all(not r <= i < r+w for r, w in fields)]
    assert diff == [(91, 181, 149)] and not u.same_code(b, fields, target)
    print('excluded', hex(p), name, j, z, n, fields, diff, b.hex(), target.hex())
    tr.finish()


if __name__ == '__main__':
    run()
