"""Follow the allocation error hook through jump-table and LSDA edges."""
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent/'l1map-grow-errors'))
from grow import build, data, pc, u, capstone


def lock(tr, a, q, lock_addr):
    # The two byte reads have PC32 addend zero, hence LOCK+4.
    o, s, x, n = tr.defs[q]
    b, fields = o.body(s, x, n)
    t = tr.t
    c = t.body(a, n)
    h, f = o.frame(s, x), t.frame(a)
    assert n == f['range'] == 99 and not u.differences(h, f)
    assert not f['lsda'] and u.same_code(b, fields, c) and o.relaxed(s, x, b, c)
    assert not u.same_code(b, fields, c[:-1])
    i, lo, hi, (cie, _), _ = o._sites[s, x]
    print('lock', hex(a), q, s, x, n, fields)
    print('object', b.hex(), cie.hex(), o.section(i)[lo:hi].hex())
    print('target', c.hex(), t._record_bytes(f['cie_va']).hex(),
          t._record_bytes(f['fde']).hex(), f)
    for j in range(n):
        if all(not r <= j < r+w for r, w in fields):
            tr.fixed += 1
            assert not u.same_code(b, fields, c[:j]+bytes([c[j]^1])+c[j+1:])
    e = {}
    for r, w in fields:
        k, y, d = o.relocations(s)[x+r]
        p = pc(c, a, r)
        assert w == 4 and d == (0 if r in (44, 86) else -4)
        if r in (15, 44, 51, 60, 86, 93):
            assert k == 2 and (p-4-d, o.symbol(y)) == lock_addr
        else:
            assert k == 9
            p = int(t.slots[p], 16)
        e[r] = p, o.symbol(y)
        print('lock rel', r, k, d, hex(pc(c, a, r)), hex(p), o.symbol(y))
    tr.done[a] = q, c, e
    tr.total += n
    return e


def run():
    tr = build()
    t = tr.t
    a = 0x141e251
    q, = [q for q in tr.defs if q.endswith('18handle_alloc_error')]
    for dest in (0x5c827a0, 0x5c9af00, 0x5c78370, 0x5c81140):
        _, edges = tr.bind(a, q)
        (a, q), = edges.values()
        assert a == dest
    dispatch, e = tr.bind(a, q)
    assert e[3][0] == 0x64fffb8 and dispatch[36:38] == b'\xff\xd1'
    _, abort = tr.bind(*e[40])
    tr.bind(*abort[5])
    a, q = e[18]
    c, f = tr.bind(a, q)
    assert a == 0x5c9ad9a and f[15][0] == 0x650005a
    calls = tr.calls(a)
    protected = {145, 203, 215, 255, 267, 290, 302}
    assert len(calls) == 15
    assert all(row == ((331, 0) if r in protected else (0, 0))
               for r, row in calls.items())
    assert f[313] == f[340] and f[318] == f[345]
    assert f[353] == (0x63f0a50, '_Unwind_Resume')
    assert c[307:310] == c[334:337] and c[331:334].hex() == '4989c6'
    assert c[349:352].hex() == '4c89f7'
    assert all(f[r] == f[60] for r in (118, 204, 256, 291))
    assert all(f[r] == f[72] for r in (130, 216, 268, 303))
    for r in (147, 204, 216, 318, 184):
        tr.bind(*f[r])
    left = lock(tr, *f[136], f[313])
    print('acquire', left)
    release = tr.done[f[318][0]][2]
    assert release[15] == left[24] and release[83] == left[74]
    assert release[74][1] == 'syscall'
    tr.bind(*left[66])
    tr.bind(*left[74])
    write = tr.done[f[204][0]][2]
    display = tr.done[f[184][0]][2]
    assert write[138] == display[443] == f[353]
    _, drop = tr.bind(*write[130])
    assert drop[202] == f[353] and drop[107][1] == "_rjem_sdallocx"
    assert all(drop[r] == drop[107] for r in (131, 178, 194))
    tr.bind(*write[144])
    assert t.frame(f[204][0])['filters'] == {1: (-1,)}
    o, s, x, n = tr.defs[q]
    for r in (51, 109, 195, 247, 277, 157):
        k, y, d = o.relocations(s)[x+r]
        assert (k, d) == (2, -4)
        j, z = o.place((2, y, 0))
        raw = o.section(j)
        base = f[r][0]
        if r != 157:
            size = o.syms[y][-1] or len(raw)
            assert not o.relocations(j) and z+size <= len(raw)
            data(t, '.rodata', base, raw[z:z+size])
            continue
        assert z == 0 and raw == bytes(16) and len(o.relocations(j)) == 4
        print('object jump table', j, raw.hex())
        linked = bytearray()
        for off in range(0, 16, 4):
            kind, sym, add = o.relocations(j)[off]
            assert kind == 2
            sec, idx = o.place((2, sym, add))
            assert sec == s
            rel = idx-x-off
            assert rel == (170, 222, 274, 307)[off//4]
            print('jump', off, sym, add, hex(a+rel))
            linked += struct.pack('<i', a+rel-base)
        data(t, '.rodata', base, linked)
        assert linked[4:] != linked[:-4]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for va, (_, code, _) in tr.done.items():
        if va == a:
            continue
        if t.frame(va)['sites']:
            nested = tr.calls(va)
            pads = {r: row for r, row in nested.items() if row and row[0]}
            if va == write[130][0]:
                assert pads == {65: (135, 0)}
            if va == f[204][0]:
                assert pads == {44: (116, 0), 84: (116, 0), 129: (142, 1)}
            if va == f[184][0]:
                assert pads == {r: (415, 0) for r in (122, 308, 342, 390)}
            continue
        for ins in md.disasm(code, va):
            print(hex(ins.address), ins.bytes.hex(), ins.mnemonic, ins.op_str or '-')
        assert ins.address+ins.size == va+len(code)
    tr.finish()


if __name__ == '__main__':
    run()
