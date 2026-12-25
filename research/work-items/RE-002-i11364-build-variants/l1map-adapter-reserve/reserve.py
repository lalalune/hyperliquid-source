"""Compare callers of the vector adapter's reserve helper across FDEs."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'l1map-hook-writers'))
from writers import Trace, pc, u
import capstone

RESERVE = 0x5c7f850


def locate(tr, a, q):
    o, s, x, n = tr.defs[q]
    t = tr.t
    c = t.body(a, n)
    b, fields = o.body(s, x, n)
    f, h = t.frame(a), o.frame(s, x)
    assert f['range'] == n and not u.differences(h, f)
    assert u.same_code(b, fields, c) and not u.same_code(b, fields, c[:-1])
    i, pos, end, (cie, _), _ = o._sites[s, x]
    print('match', hex(a), q, s, x, n, fields)
    print('object', b.hex(), cie.hex(), o.section(i)[pos:end].hex(), h['lsda'])
    print('target', c.hex(), hex(f['cie_va']), t._record_bytes(f['cie_va']).hex(),
          hex(f['fde']), t._record_bytes(f['fde']).hex(), f['lsda_va'], f['lsda'],
          f['sites'], f['filters'], f['personality'])
    for j in range(len(h['lsda'])):
        bad = bytearray(h['lsda'])
        bad[j] ^= 1
        assert 'lsda' in u.differences(dict(h, lsda=bad), f)
    edges = {}
    for at, (kind, sym, add) in sorted(o.relocations(s).items()):
        r = at-x
        assert kind in (2, 4, 9) and add == (5 if r == 204 else -4)
        base = pc(c, a, r)-4-add
        dest = int(t.slots[base], 16) if kind == 9 and base in t.slots else base
        edges[r] = dest, o.symbol(sym)
        print('rel', r, kind, add, o.symbol(sym), hex(base), hex(dest))
    assert edges[204] == edges[217] and pc(c, a, 204) == pc(c, a, 217)+9
    assert set(fields) == {(r, 4) for r in edges}
    for j in range(n):
        if all(not r <= j < r+4 for r in edges):
            tr.fixed += 1
            assert not u.same_code(b, fields, c[:j]+bytes([c[j]^1])+c[j+1:])
    tr.total += n
    tr.tables += 1
    tr.done[a] = q, c, edges
    return edges




def run():
    tr = Trace()
    t = tr.t
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    missing = []
    pads = []
    unprotected = []
    reserve_names = set()
    for a in sorted(t.fdes):
        if not 0x5c70000 <= a < 0x5cb0000:
            continue
        f = t.frame(a)
        n = f['range']
        c = t.body(a, n)
        fields = [r+1 for r, v in enumerate(c[:-4]) if v == 232 and pc(c, a, r+1) == RESERVE]
        if not fields:
            continue
        ins = list(md.disasm(c, a))
        assert fields == [i.address-a+1 for i in ins if i.mnemonic == 'call'
                          and i.op_str == hex(RESERVE)]
        names = []
        for q, (o, s, x, m) in tr.defs.items():
            if n == m and u.same_code(*o.body(s, x, n), c) and o.relaxed(s, x, o.body(s, x, n)[0], c):
                assert not u.differences(o.frame(s, x), f)
                names.append(q)
        print('candidates', hex(a), n, fields, sorted(names))
        if not names:
            missing.append(a)
            print('unbound', hex(a), f['sites'], [c[r-1:r+4].hex() for r in fields])
            continue
        q = sorted(names)[0]
        if a == 0x5ca08c0:
            edges = locate(tr, a, q)
            o, s, x, _ = tr.defs[q]
            k, y, d = o.relocations(s)[x+204]
            assert (k, d) == (2, 5)
            j, off = o.place((2, y, 0))
            raw = o.section(j)[off:]
            addr = edges[204][0]
            z = t._offset('.rodata', addr)
            print('literal', hex(addr), raw.hex())
            assert len(raw) > 9 and t.data[z:z+len(raw)] == raw
            assert raw != t.data[z+1:z+1+len(raw)]
        else:
            _, edges = tr.bind(a, q)
        calls = tr.calls(a) if f['lsda'] else {}
        for r in fields:
            assert edges[r][0] == RESERVE
            reserve_names.add(edges[r][1])
            bad = c[:r]+bytes([c[r]^1])+c[r+1:]
            o, s, x, _ = tr.defs[q]
            assert u.same_code(*o.body(s, x, n), bad) and pc(bad, a, r) != RESERVE
            print('call field', hex(a+r), c[r-1:r+4].hex(), 'redirect', hex(pc(bad, a, r)))
            if f['lsda']:
                pad, action = calls[r-1]
                assert pad and not action
                pads.append((hex(a), r, pad))
            else:
                unprotected.append((hex(a), r))
    name, = reserve_names
    body, e = tr.bind(RESERVE, name)
    assert e[112] == e[126] and e[112][0] == 0x141e264
    assert e[78][0] == 0x5c8b9f0
    tr.bind(*e[78])
    assert not t.frame(RESERVE)['lsda'] and not t.frame(e[78][0])['lsda']
    for i in md.disasm(body, RESERVE):
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or '-')
    for a, r in ((0x5ca5b30, 71), (0x5cace50, 198)):
        c = tr.done[a][1]
        assert c[r:r+11].hex() == 'b90100000041b801000000'
    assert (len(missing), len(pads), len(unprotected)) == (12, 10, 13)
    assert [p for _, _, p in pads] == [717, 1788, 409, 786, 784, 784, 786, 786, 786, 786]
    for a, frees, resume in ((0x5c83130, [773, 799], 807), (0x5c93da0, [1833], 1841),
                             (0x5c9a0a0, [435], 443), (0x5ca08c0, [806], 814)):
        _, c, edges = tr.done[a]
        for r in frees:
            assert edges[r] == (0x635de30, '_rjem_sdallocx')
            assert c[r-4:r].hex() == '31d2ff15'
        assert edges[resume] == (0x63f0a50, '_Unwind_Resume')
        assert c[resume-4:resume].hex() == '4889dfe8'
    obj = tr.done[0x5c93da0][1]
    assert obj[756:767].hex() == 'b90800000041b818000000'
    assert obj[1818:1826].hex() == '48c1e003488d3440'
    assert tr.done[0x5ca08c0][1][784:786].hex() == 'eb00'
    print('unbound', len(missing), 'pads', len(pads), pads, 'no LSDA', len(unprotected), unprotected)
    tr.finish()


if __name__ == '__main__':
    run()
