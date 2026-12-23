"""Static binding of both unwrap paths through the payload cleanup."""
import sys
from pathlib import Path

P = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(P/'l1map-drop-twins'))
from twins import u, pc, header, digest, OUT


def run():
    t = u.load_target()
    print(u.SHA256)
    definitions = {}
    for crate in ('core', 'std'):
        path, = OUT.glob(f'*.{crate}-*rcgu.o.rcgu.o')
        o = u.Object(path.read_bytes())
        print(crate, path.name, digest(path.read_bytes()))
        for names, s, x, n in o.functions():
            for name in names:
                definitions[name] = o, s, x, n
    visited = set()

    def bind(a, name):
        o, s, x, n = definitions[name]
        f = t.frame(a)
        h = o.frame(s, x)
        b, fields = o.body(s, x, n)
        c = t.body(a, f['range'])
        print('binding', hex(a), name, s, x, n, fields, u.differences(h, f), u.same_code(b, fields, c))
        assert n == f['range'] and not u.differences(h, f) and u.same_code(b, fields, c)
        assert not u.same_code(b, fields, c[:-1])
        i, pos, end, (cie, _), _ = o._sites[s, x]
        print('target', c.hex(), hex(f['cie_va']), t._record_bytes(f['cie_va']).hex(),
              hex(f['fde']), t._record_bytes(f['fde']).hex(), f['lsda_va'], f['lsda'], f['sites'])
        print('object', b.hex(), cie.hex(), o.section(i)[pos:end].hex(), h['lsda'])
        visited.add(a)
        for j in range(n):
            if all(not r <= j < r+w for r, w in fields):
                assert not u.same_code(b, fields, c[:j]+bytes([c[j]^1])+c[j+1:])
        edges = {}
        for r, w in fields:
            k, sym, d = o.relocations(s)[x+r]
            assert w == 4 and d == -4 and k in (2, 4, 9)
            ptr = pc(c, a, r)
            dest = int(t.slots[ptr], 16) if k == 9 else ptr
            print('field', r, k, o.symbol(sym), hex(ptr), hex(dest))
            edges[r] = dest, o.symbol(sym), sym
        return o, c, edges

    for root in (0x247c0f0, 0x524fc70):
        c = t.body(root, 849)
        assert t.frame(root)['sites'][1] == (832, 13, 847, 0)
        assert c[839:841] == b'\xff\x15' and t.slots[pc(c, root, 841)] == '0x1680c10'
        print('root', hex(root+839), c[832:].hex())
    name, = [q for q in definitions if q.endswith('6option13unwrap_failed')]
    a = 0x1680c10
    for r, expected in [(21, 0x1680e60), (14, 0x1680e80), (40, 0x5c826c0),
                        (25, 0x5c78380), (5, 0x5c812d0)]:
        o, c, edges = bind(a, name)
        assert t.frame(a)['lsda'] is None
        if a == 0x1680c10:
            ptr, _, sym = edges.pop(10)
            s, x = o.place((2, sym, 0))
            length = int.from_bytes(c[15:19], 'little')
            at = t._offset('.rodata', ptr)
            msg = o.section(s)[x:x+length]
            assert len(msg) == length == 43 and msg == t.data[at:at+length]
            assert msg != t.data[at+1:at+length+1]
            print('message', hex(ptr), msg.hex(), msg.decode())
        assert list(edges) == [r]
        a, name, _ = edges[r]
        assert a == expected
    o, c, edges = bind(a, name)
    f = t.frame(a)
    assert f['sites'] == [(55, 17, 122, 0), (72, 82, 0, 0)]
    assert 'lsda' in u.differences(dict(f, lsda=f['lsda'].replace(b'\x7a', b'\x7b')), f)
    assert edges[68][:2] == edges[118][:2] and edges[68][0] == 0x5c9b316
    assert edges[142][:2] == (0x635de30, '_rjem_sdallocx')
    assert edges[150][:2] == (0x63f0a50, '_Unwind_Resume')
    # Recover the static argument tag and its propagation to the branch.
    assert t.body(0x1680c10, 25)[14] == 0xbe
    assert t.body(0x1680e60, 18)[4:12].hex() == '488d347501000000'
    assert t.body(0x1680e80, 44)[8:24].hex() == '48897df0488975f8488d45f0488945d8'
    assert t.body(0x5c826c0, 29)[8:23].hex() == '0f10070f1145e848897df8488d7de8'
    assert t.body(0x5c78380, 9)[:5].hex() == '554889e5e8'
    assert c[9:20].hex() == '488b0f488b4108a8017536'
    assert c[74:80].hex() == '488b0948d1e8'
    for tag in (2*length+1, 2*length):
        start = 20 + (c[19] if tag & 1 else 0)
        call = next(r-2 for r in (68, 118) if r-2 >= start)
        assert c[call:call+2] == bytes.fromhex('ff15')
        pad, = [pad for lo, n, pad, action in f['sites'] if lo <= call < lo+n]
        assert (call, pad) == ((116, 0) if tag == 87 else (66, 122))
        print('tag', tag, 'branch', hex(a+start), 'hook call', hex(a+call), 'landing offset', pad)
    for r, size in [(58, 32), (108, 16)]:
        va, _, sym = edges[r]
        s, x = o.place((2, sym, 0))
        raw = o.section(s)
        at = t._offset('.data.rel.ro', va)
        assert x == 0 and len(raw) == 56 and raw == t.data[at:at+56]
        assert int.from_bytes(raw[8:16], 'little') == size
        print('table', hex(va), s, raw.hex())
        rel = o.relocations(s)
        assert set(rel) == {24, 32, 40, 48} | ({0} if size == 32 else set())
        if size == 16:
            assert va not in t.slots
        for off, (k, y, add) in sorted(rel.items()):
            assert (k, add) == (1, 0)
            print('slot', hex(va+off), t.slots[va+off])
            bind(int(t.slots[va+off], 16), o.symbol(y))
    assert len(visited) == 15
    header(t, visited)


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('enable assertions')
    run()
