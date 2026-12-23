"""Join the panic hook's call sites to the linked guard and Rust callees."""
import sys
from pathlib import Path
import capstone

P = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(P/'l1map-drop-twins'))
from twins import u, pc, header, digest, OUT


class Trace:
    def __init__(self):
        if not __debug__:
            raise RuntimeError('assertions required')
        self.t = u.load_target()
        self.defs = {}
        self.done = {}
        self.total = self.fixed = self.tables = 0
        print('RE-002 #11364', u.SHA256)
        for crate in ('std', 'core'):
            path, = OUT.glob(f'*.{crate}-*rcgu.o.rcgu.o')
            print(path.name, digest(path.read_bytes()))
            o = u.Object(path.read_bytes())
            for names, s, x, n in o.functions():
                for q in names:
                    self.defs.setdefault(q, (o, s, x, n))

    def bind(self, a, q):
        if a in self.done:
            assert self.done[a][0] == q
            return self.done[a][1:]
        t = self.t
        o, s, x, n = self.defs[q]
        b, fields = o.body(s, x, n)
        f, h = t.frame(a), o.frame(s, x)
        c = t.body(a, n)
        assert n == f['range'] and not u.differences(h, f)
        assert u.same_code(b, fields, c) and o.relaxed(s, x, b, c)
        assert not u.same_code(b, fields, c[:-1])
        i, pos, end, (cie, _), _ = o._sites[s, x]
        print('match', hex(a), q, s, x, n, fields)
        print('object', b.hex(), cie.hex(), o.section(i)[pos:end].hex(), h['lsda'])
        print('target', c.hex(), hex(f['cie_va']), t._record_bytes(f['cie_va']).hex(),
              hex(f['fde']), t._record_bytes(f['fde']).hex(), f['lsda_va'], f['lsda'],
              f['sites'], f['filters'], f['personality'])
        self.total += n
        for j in range(n):
            if all(not r <= j < r+w for r, w in fields):
                self.fixed += 1
                assert not u.same_code(b, fields, c[:j]+bytes([c[j]^1])+c[j+1:])
        if f['lsda']:
            self.tables += 1
            for j in range(len(h['lsda'])):
                bad = bytearray(h['lsda'])
                bad[j] ^= 1
                assert 'lsda' in u.differences(dict(h, lsda=bad), f)
        edges = {}
        for at, (k, y, d) in sorted(o.relocations(s).items()):
            if not x <= at < x+n:
                continue
            r = at-x
            assert (r, 4) in fields
            if k == 23:
                ptr = int.from_bytes(c[r:r+4], 'little', signed=True)
                dest = ptr-d
            else:
                assert k in (2, 4, 9) and d == -4
                ptr = pc(c, a, r)
                dest = int(t.slots[ptr], 16) if k == 9 and ptr in t.slots else ptr
            print('rel', r, k, d, o.symbol(y), hex(ptr), hex(dest))
            edges[r] = dest, o.symbol(y)
        assert len(edges) == len(fields)
        self.done[a] = q, c, edges
        return c, edges

    def calls(self, a):
        c = self.done[a][1]
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        sites = self.t.frame(a)['sites']
        out = {}
        for ins in md.disasm(c, a):
            r = ins.address-a
            print(hex(ins.address), ins.bytes.hex(), ins.mnemonic, ins.op_str or '-')
            if ins.mnemonic == 'call':
                ip = r + ins.size - 1
                rows = [(p, act) for lo, n, p, act in sites if lo <= ip < lo+n]
                assert len(rows) <= 1
                out[r] = rows[0] if rows else None
                print('call', r, 'ip-1', ip, out[r])
        assert ins.address+ins.size == a+len(c)
        return out

    def finish(self):
        header(self.t, self.done)
        print('bodies bytes fixed LSDA', len(self.done), self.total, self.fixed, self.tables)


def run():
    tr = Trace()
    t = tr.t
    a = 0x5c9b316
    handler = t.body(0x5c812d0, 154)
    for r in (68, 118):
        assert handler[r-2:r].hex() == 'ff15'
        assert t.slots[pc(handler, 0x5c812d0, r)] == hex(a)
    q, = [q for q in tr.defs if q.endswith('15panic_with_hook')]
    c, e = tr.bind(a, q)
    assert t.frame(a)['filters'] == {1: (-1,)}
    calls = tr.calls(a)
    assert {r: v for r, v in calls.items() if v and v[0]} == {
        112: (454, 0), 143: (454, 0), 162: (454, 0), 201: (454, 0), 457: (470, 1)}
    assert calls[204] == (0, 0) and calls[43] is None
    assert e[205] == e[458] and e[466] == (0x63f0a50, '_Unwind_Resume')
    assert e[472][0] == 0x1680cab and e[472][1].endswith('16panic_in_cleanup')
    for r in (45, 145, 205, 234, 247, 277, 296, 316, 372, 387, 407, 432, 444, 450, 458, 472):
        tr.bind(*e[r])
    guard, g = tr.done[0x5c74110][1:]
    assert e[60] == e[241] == g[3] == g[33] and g[3][0] == 0x64fffc8
    assert guard[12:30].hex() == 'f00fc130ffce89f025ffffffbff7d87001c3'
    tr.bind(*g[39])
    count, inc = tr.done[0x5c9f150][1:]
    assert inc[19] == inc[31] == inc[40] == e[213] and e[213][0] == -1120
    assert c[209:218].hex() == '64c60425a8fbffff00'
    assert count[15:24].hex() == '64803c25a8fbffff00'
    o, s, x, _ = tr.defs[q]
    for r, length in ((307, 34), (398, 71), (420, 45)):
        _, y, _ = o.relocations(s)[x+r]
        j, z = o.place((2, y, 0))
        assert (o.syms[y][-1] or len(o.section(j))) == length
        raw = o.section(j)[z:z+length]
        off = t._offset('.rodata', e[r][0])
        assert raw == t.data[off:off+length] and raw != t.data[off+1:off+1+length]
        print('diagnostic', r, raw.hex(), raw)
    tr.finish()


if __name__ == '__main__':
    run()
