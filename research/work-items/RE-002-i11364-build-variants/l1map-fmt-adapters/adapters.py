"""Compare the two fmt::Write adapters used by the panic hook."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'l1map-hook-guard'))
from guard import Trace


def run():
    tr = Trace()
    t = tr.t
    tables = []
    for a, tag, v, expected in (
        (0x5cad560, 'Stderr', 0x64c2ec0, [0x5c742f0, 0x5ca5c70, 0x5cad190, 0x5cad230]),
        (0x5caca20, '3Vec', 0x64c2e30, [0x5c742f0, 0x5ca5b30, 0x5cace50, 0x5cacf40]),
    ):
        q, = [k for k in tr.defs if tag in k and '9write_fmt' in k and tr.defs[k][3] == 148]
        c, e = tr.bind(a, q)
        assert c[33:36].hex() == '488d35' and e[36][0] == v
        assert tr.calls(a)[44] == (116, 0)
        fmt, edges = tr.bind(*e[46])
        assert e[46][0] == 0x1680500 and not edges and not t.frame(e[46][0])['sites']
        assert fmt[52:60].hex() == '488b4e1848894da8'
        assert fmt[117:120] == fmt[196:199] == bytes.fromhex('ff55a8')
        assert fmt[398:402].hex() == '488b4618' and fmt[425:427].hex() == 'ffe0'
        o, s, x, _ = tr.defs[q]
        j, z = o.place((2, o.relocations(s)[x+36][1], 0))
        raw = o.section(j)
        off = t._offset('.data.rel.ro', v)
        assert z == 0 and len(raw) == 48 and raw == t.data[off:off+48]
        assert raw != t.data[off+1:off+49]
        assert raw[8:24] == (16).to_bytes(8, 'little')+(8).to_bytes(8, 'little')
        print('adapter', hex(v), j, raw.hex())
        rel = o.relocations(j)
        assert {r for r in range(48) if v+r in t.slots} == set(rel) == {0, 24, 32, 40}
        targets = [int(t.slots[v+r], 16) for r in sorted(rel)]
        assert targets == expected
        tables.append((raw, targets))
        for r, p in zip(sorted(rel), targets):
            k, y, add = rel[r]
            assert (k, add) == (1, 0)
            print('slot', hex(v+r), hex(p), o.symbol(y))
            body, dest = tr.bind(p, o.symbol(y))
            if r == 0:
                assert dest[12] == e[101] == e[130]
            elif r == 40:
                assert dest == {9: e[36], 15: e[46]}
            elif p == 0x5ca5c70:
                pads = tr.calls(p)
                assert {r: pad for r, pad in pads.items() if pad[0]} == {172: (219, 0)}
                assert pads[133] == (0, 0) and dest[134] == dest[173] == e[101]
                assert body[177:180] == body[219:222] == bytes.fromhex('4d8926')
                assert body[222:225].hex() == '4889c7'
                assert dest[226] == e[138] == (0x63f0a50, '_Unwind_Resume')
            else:
                assert not t.frame(p)['lsda']
    (a, left), (b, right) = tables
    assert a == b and left[0] == right[0] and all(x != y for x, y in zip(left[1:], right[1:]))
    assert tr.done[left[2]][2][143] == (left[1], tr.done[left[1]][0])
    assert tr.done[right[2]][2][219] == tr.done[right[1]][2][95]
    print('raw table swap invisible, resolved method mismatches', [24, 32, 40])
    tr.finish()


if __name__ == '__main__':
    run()
