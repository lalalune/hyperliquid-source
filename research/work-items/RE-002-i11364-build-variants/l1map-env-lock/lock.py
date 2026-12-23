"""Join vars_os cleanup sites to shared lock, drop and diagnostic targets."""
from pathlib import Path
import sys
import struct

sys.path.insert(0, str(Path(__file__).resolve().parent.parent/'l1map-hook-guard'))
from guard import Trace, u, pc, digest, capstone

V = 0x5c9a710
G = 0x5c81950


def data(t, section, va, raw):
    p = t._offset(section, va)
    assert raw == t.data[p:p+len(raw)] and raw != t.data[p+1:p+1+len(raw)]
    print(section, hex(va), raw.hex())


def diagnostic(tr, a, r, line, col):
    q, c, edges = tr.done[a]
    o, s, x, n = tr.defs[q]
    k, y, d = o.relocations(s)[x+r]
    assert k == 2 and d == -4
    j, z = o.place((2, y, 0))
    assert z == 0
    raw = o.section(j)
    addr = edges[r][0]
    print('diagnostic', hex(a), r, j)
    if not line:
        assert len(raw) == 36 and not o.relocations(j)
        data(tr.t, '.rodata', addr, raw)
        return
    data(tr.t, '.data.rel.ro', addr, raw)
    zero, size, l, column = struct.unpack('<QQII', raw)
    assert (zero, l, column) == (0, line, col)
    (pos, (kind, sym, add)), = o.relocations(j).items()
    assert (pos, kind) == (0, 1)
    sec, off = o.place((2, sym, add))
    path = o.section(sec)[off:off+size]
    assert len(path) == size and path.endswith(b'.rs')
    print('source', sec, off, path, l, column)
    dest = int(tr.t.slots[addr], 16)
    data(tr.t, '.rodata', dest, path)
    return dest


def run():
    tr = Trace()
    t = tr.t
    path, = Path('work/i11364/peer/x86_64-unknown-linux-gnu/release/deps').glob(
        'hl_rsc_g_std_bin*.std-*rcgu.o.rcgu.o')
    print(path.name, digest(path.read_bytes()))
    o = u.Object(path.read_bytes())
    for names, s, x, n in o.functions():
        for q in names:
            tr.defs[q] = o, s, x, n
    q, = [q for q in tr.defs if q.endswith('3env7vars_os')]
    _, s, x, n = tr.defs[q]
    b, fields = o.body(s, x, n)
    c = t.body(V, n)
    h, f = o.frame(s, x), t.frame(V)
    assert n == f['range'] == 1180 and not u.differences(h, f)
    assert u.same_code(b, fields, c) and o.relaxed(s, x, b, c)
    assert not u.same_code(b, fields, c[:-1])
    i, lo, hi, (cie, _), _ = o._sites[s, x]
    print('match', hex(V), q, s, x, n, fields)
    print('object', b.hex(), cie.hex(), o.section(i)[lo:hi].hex(), h)
    print('target', c.hex(), t._record_bytes(f['cie_va']).hex(),
          t._record_bytes(f['fde']).hex(), f)
    for j in range(n):
        if all(not r <= j < r+w for r, w in fields):
            tr.fixed += 1
            assert not u.same_code(b, fields, c[:j]+bytes([c[j]^1])+c[j+1:])
    for j in range(len(h['lsda'])):
        bad = bytearray(h['lsda'])
        bad[j] ^= 1
        assert u.differences(dict(h, lsda=bad), f) == ['lsda']
    e = {}
    for at, (k, y, d) in sorted(o.relocations(s).items()):
        r = at-x
        assert (r, 4) in fields and k in (2, 4, 9)
        assert d == (4 if r == 54 else -4)
        p = pc(c, V, r)
        dest = int(t.slots[p], 16) if k == 9 and p in t.slots else p
        e[r] = dest, o.symbol(y)
        print('rel', r, k, d, o.symbol(y), hex(p), hex(dest))
    assert len(fields) == len(e)
    tr.done[V] = q, c, e
    tr.total += n
    tr.tables += 1
    calls = tr.calls(V)
    assert {r: row for r, row in calls.items() if row and row[0]} == {
        743: (1058, 0), 946: (1113, 0), 994: (1093, 0), 1034: (1113, 0),
        1050: (1075, 0), 1166: (1174, 1)}
    assert f['filters'] == {1: (-1,)}
    assert calls[1012] == calls[1068] == calls[1120] == (0, 0)
    assert e[948] == e[996] and e[1036] == e[1052] and e[1014] == e[1168]
    assert all(e[r] == e[19] for r in (41, 862, 960, 1008, 1134, 1162))
    assert e[54] == (e[19][0]+8, e[19][1])
    other = t.body(G, t.frame(G)['range'])
    for r, z in ((19, 19), (54, 54), (966, 205), (1014, 223), (1168, 291),
                 (1036, 239), (1155, 278), (1176, 299)):
        p = pc(c, V, r)
        assert p == pc(other, G, z)
        print('shared', r, z, hex(p), other[z-2:z+4].hex())
    for r in (745, 1069, 1121, 966, 1014, 1176, 948):
        tr.bind(*e[r])
    grow, pair, vec, read, wake = [e[r][0] for r in (745, 1069, 1121, 966, 1014)]
    assert tr.done[grow][2][99] == e[1036]
    for a in (pair, vec):
        assert list(tr.done[a][2].values()) == [e[1107]]*2
    left, right = tr.done[read][2], tr.done[wake][2]
    assert left[75] == right[129] == right[179]
    tr.bind(*left[401])
    _, panic = tr.bind(*right[211])
    assert panic[14] == left[401]
    assert diagnostic(tr, V, 934, 85, 44) == diagnostic(tr, V, 981, 86, 44)
    diagnostic(tr, read, 383, 0, 0)
    diagnostic(tr, wake, 193, 0, 0)
    assert diagnostic(tr, read, 390, 143, 13) == diagnostic(tr, wake, 200, 270, 9)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    # Follow both outcomes of each conditional branch. Calls return normally
    # here except for resume. The action-1 edge is checked above via LSDA.
    insns = {i.address: i for i in md.disasm(c, 0)}

    def paths(r, seen=()):
        assert r not in seen and r in insns
        i = insns[r]
        if r == 1154:
            assert i.mnemonic == 'call' and int(i.op_str, 16)+V == e[1155][0]
            return {(r,)}
        nxt = [r+i.size] if i.mnemonic != 'jmp' else []
        if i.mnemonic.startswith('j'):
            nxt.append(int(i.op_str, 16))
        return {((r,) if i.mnemonic == 'call' else ()) + tail
                for p in nxt for tail in paths(p, seen+(r,))}

    for pad, before in ((1058, [(1068,)]), (1075, [(), (1105,)]),
                        (1093, [(1105,)]), (1113, [()])):
        routes = paths(pad)
        assert routes == {pre+(1120,)+wake_call+(1154,)
                          for pre in before for wake_call in [(), (1166,)]}
        print('cleanup paths', pad, sorted(routes))
    for a in (pair, vec, read, wake):
        for ins in md.disasm(tr.done[a][1], a):
            print(hex(ins.address), ins.bytes.hex(), ins.mnemonic, ins.op_str or '-')
    tr.finish()


if __name__ == '__main__':
    run()
