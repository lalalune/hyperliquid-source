"""Resolve small_probe_read placements by caller and follow their error drop."""
import sys
import capstone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'l1map-grow-errors'))
from grow import build, diagnostic, u, pc

A, B, C = 0x5c7f8e0, 0x5c7fa30, 0x5c7fb80


def run():
    tr = build()
    t = tr.t
    probes = {}
    destinations = {}
    for a in (A, B, C, 0x5c75580, 0x5c75850, 0x5c82d70):
        f = t.frame(a)
        n = f['range']
        body = t.body(a, n)
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        direct = {}
        for i in md.disasm(body, a):
            if i.mnemonic == "call" and i.bytes[0] == 232:
                direct[i.address-a+1] = i.op_str
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or "-")
        assert i.address+i.size == a+n
        if a in (0x5c75580, 0x5c75850, 0x5c82d70):
            print("direct calls", direct)
            destinations[a] = direct
        names = [q for q, (o, s, x, m) in tr.defs.items()
                 if m == n and u.same_code(*o.body(s, x, n), body)]
        print('candidates', hex(a), n, names)
        assert not f['lsda']
        if a == 0x5c75580:
            assert not names and n == 707
            print('unbound', body.hex(), t._record_bytes(f['fde']).hex())
            continue
        q, = names
        c, edges = tr.bind(a, q)
        if a in (A, B, C):
            assert 'small_probe_read' in q
            probes[a] = q
            assert [edges[i][0] for i in (211, 251, 267, 305)] == [
                0x5c74b90, 0x64c3018, 0x16817e0, 0x5c7f850]
            diagnostic(tr, a, 251, 434, 49)
    assert probes[A] == probes[C] != probes[B]
    assert tr.done[A][2] == tr.done[C][2]
    assert tr.done[A][1] != tr.done[C][1]
    for a, dst, offsets in ((0x5c75580, A, (154, 226)), (0x5c75850, B, (154, 230)),
                            (0x5c82d70, C, (59, 148))):
        c = t.body(a, t.frame(a)['range'])
        for r in offsets:
            assert destinations[a][r] == hex(dst)
            assert c[r-1] == 232 and pc(c, a, r) == dst
            print('xref', hex(a+r-1), c[r-1:r+4].hex(), hex(dst))
            if a not in tr.done:
                continue
            q, _, edges = tr.done[a]
            assert edges[r] == (dst, probes[dst])
            o, s, x, n = tr.defs[q]
            bad = c[:r]+(A-a-r-4).to_bytes(4, 'little', signed=True)+c[r+4:]
            assert u.same_code(*o.body(s, x, n), bad) and pc(bad, a, r) == A != dst
            print('masked redirect', hex(a+r), hex(A), 'same symbol', probes[A] == probes[dst])
    edges = tr.done[C][2]
    for r in (211, 267, 305):
        tr.bind(*edges[r])
    grow = tr.done[0x5c82d70][2][497]
    assert grow == tr.done[0x5c75850][2][579]
    assert grow[0] == 0x5c8b9f0 and destinations[0x5c75580][569] == hex(grow[0])
    assert tr.done[0x5c7f850][2][78][0] == grow[0]
    tr.bind(*grow)
    drop = edges[211][0]
    calls = tr.calls(drop)
    assert calls[65] == (135, 0)
    assert t.frame(drop)['sites'] == [(62, 5, 135, 0), (67, 139, 0, 0)]
    q, c, rel = tr.done[drop]
    assert c[65:67] == bytes.fromhex('ffd0')
    assert c[67:105] == c[138:176]
    assert c[111:116] == c[182:187] == bytes.fromhex("be18000000")
    assert c[75:77] == c[146:148] == bytes.fromhex("7422")
    for r in (107, 131, 178, 194):
        assert rel[r] == (0x635de30, '_rjem_sdallocx')
    assert rel[202] == (0x63f0a50, '_Unwind_Resume')
    print('mirrored size and alignment handling', c[67:105].hex())
    tr.finish()


if __name__ == '__main__':
    run()
