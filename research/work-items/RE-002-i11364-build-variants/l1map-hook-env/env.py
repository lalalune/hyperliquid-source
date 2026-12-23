"""Compare both sides of the style query, including the divergent wake exits."""
import sys
from pathlib import Path
import capstone

P = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(P/'l1map-hook-guard'))
from guard import Trace, pc, u, digest

A, B = 0x5c9af30, 0x5c81950


def decode(code):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ins = {i.address: (i.mnemonic, i.op_str) for i in md.disasm(code, 0)}
    print('instructions', ins)
    return ins


def negative(tr, name, a):
    o, s, x, n = tr.defs[name]
    h, f = o.frame(s, x), tr.t.frame(a)
    b, fields = o.body(s, x, n)
    c = tr.t.body(a, f['range'])
    i, lo, hi, (cie, _), _ = o._sites[s, x]
    print('visitor', name, s, x, n, fields, b.hex(), cie.hex(),
          o.section(i)[lo:hi].hex(), h, u.differences(h, f))
    assert not u.same_code(b, fields, c)
    ins = decode(b)
    if a == A:
        assert not u.differences(h, f)
        assert [j for j in range(n) if b[j] != c[j] and
                all(not r <= j < r+w for r, w in fields)] == [91]
        assert ins[89][1].startswith('rsi, ') and ins[96][0] == 'call'
        return o.symbol(o.relocations(s)[x+97][1])
    assert n == 306 and u.differences(h, f) == ['range', 'cfa', 'lsda']
    assert ins[11] == ('mov', 'r14, rsi') and ins[226][0] == 'jmp'
    assert h['sites'] == [(0, 232, 0, 0), (232, 14, 248, 0),
                          (246, 39, 0, 0), (285, 13, 300, 1)]
    assert h['filters'] == f['filters'] == {1: (-1,)}
    for r in (228, 294):
        assert o.symbol(o.relocations(s)[x+r][1]).endswith('wake_writer_or_readers')


def run():
    tr = Trace()
    q, = [q for q in tr.defs if q.endswith('19get_backtrace_style')]
    negative(tr, negative(tr, q, A), B)
    t = tr.t
    hook = t.body(0x5c9b059, t.frame(0x5c9b059)['range'])
    assert t.slots[pc(hook, 0x5c9b059, 42)] == hex(A)
    print('hook', hook[40:46].hex())
    path, = Path('work/i11364/peer/x86_64-unknown-linux-gnu/release/deps').glob(
        'hl_rsc_g_std_bin*.std-*rcgu.o.rcgu.o')
    print(path.name, digest(path.read_bytes()))
    o = u.Object(path.read_bytes())
    tr.defs = {name: (o, s, x, n) for names, s, x, n in o.functions() for name in names}
    caller, refs = tr.bind(A, q)
    assert refs[19] == refs[200] and refs[97][0] == B
    assert decode(caller)[89][1].startswith('rdx, ')
    assert t.frame(A)['sites'] is None and caller[96] == 0xe8
    name = refs[97][1]
    assert 'unix6getenv0' in name
    _, s, x, n = tr.defs[name]
    b, fields = o.body(s, x, n)
    f, h = t.frame(B), o.frame(s, x)
    c = t.body(B, n)
    assert n == f['range'] == 303 and not u.differences(h, f)
    assert u.same_code(b, fields, c) and o.relaxed(s, x, b, c)
    i, lo, hi, (cie, _), _ = o._sites[s, x]
    print('match', hex(B), name, s, x, n, fields)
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
    edges = {}
    for at, (k, y, d) in sorted(o.relocations(s).items()):
        r = at-x
        assert (r, 4) in fields and k in (2, 4, 9)
        assert d == (4 if r == 54 else -4)
        p = pc(c, B, r)
        dest = int(t.slots[p], 16) if k == 9 and p in t.slots else p
        edges[r] = dest, o.symbol(y)
        print('rel', r, k, d, o.symbol(y), hex(p), hex(dest))
    assert len(fields) == len(edges)
    assert all(edges[r] == edges[19] for r in (41, 167, 199, 217, 257, 285))
    assert edges[54] == (edges[19][0]+8, edges[19][1])
    assert edges[223] == edges[291] and edges[278][1] == '_Unwind_Resume'
    tr.done[B] = name, c, edges
    tr.tables += 1
    tr.total += n
    calls = tr.calls(B)
    assert calls[221] == (0, 0) and calls[237] == (245, 0)
    assert calls[277] == (0, 0) and calls[289] == (297, 1)
    assert f['filters'] == {1: (-1,)}
    ins = decode(c)
    assert ins[11] == ('mov', 'r14, rdx') and ins[184] == ('mov', 'rax, rbx')
    assert ins[227] == ('jmp', '0xb8')
    tr.finish()


if __name__ == '__main__':
    run()
