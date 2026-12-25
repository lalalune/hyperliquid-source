"""Node #115. Compare RawVec growth specializations and both error exits."""
import sys
from pathlib import Path

P = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(P/'l1map-hook-guard'))
from guard import Trace, capstone, pc, digest, u
sys.path.insert(0, str(P/"l1map-env-lock"))
from lock import diagnostic, data


def build():
    tr = Trace()
    for crate in ('std', 'alloc'):
        path, = Path('work/i11364/peer/x86_64-unknown-linux-gnu/release/deps').glob(
            f'hl_rsc_g_std_bin*.{crate}-*rcgu.o.rcgu.o')
        print(path.name, digest(path.read_bytes()))
        o = u.Object(path.read_bytes())
        for names, s, x, n in o.functions():
            for q in names:
                tr.defs[q] = o, s, x, n
    return tr


def show(tr):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for a, (_, c, _) in tr.done.items():
        assert tr.t.frame(a)['lsda'] is None
        for i in md.disasm(c, a):
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or '-')
        assert i.address+i.size == a+len(c)
    tr.finish()


def run():
    tr = build()
    t = tr.t
    sizes = [24, 560, 456, 72, 48, 88, 32, 56, 4, 16, 8]
    aliases = []
    for j, size in enumerate(sizes):
        a = 0x5c8b150+112*j
        c = t.body(a, 103)
        names = []
        for q, (o, s, x, n) in sorted(tr.defs.items()):
            if n != len(c) or '8grow_one' not in q:
                continue
            if u.same_code(*o.body(s, x, n), c):
                assert not u.differences(o.frame(s, x), t.frame(a))
                names.append(q)
        print('aliases', hex(a), names)
        aliases.append(len(names))
        _, e = tr.bind(a, names[0])
        if j == 0:
            grow, error = e[59], e[99]
        assert e == {59: grow, 99: error}
        assert c[43:45] == b'\x41\xb8' and c[49:51] == b'\x41\xb9'
        assert int.from_bytes(c[45:49], 'little') == (2 if size == 4 else 8)
        assert int.from_bytes(c[51:55], 'little') == size
        assert c[58] == 232 and c[97:99] == b'\xff\x15'
        assert pc(c, a, 99) == 0x64df498
        bad = bytearray(c)
        bad[59] ^= 1
        assert pc(bad, a, 59) != grow[0]
        # Distinct immediates disambiguate the eleven identical CFI programs.
        assert all(c[43:55] != t.body(0x5c8b150+112*k, 103)[43:55] for k in range(j))
    print('aliases per layout', aliases)
    assert grow[0] == 0x5c8b9f0 and error[0] == 0x141e264
    _, alloc = tr.bind(*grow)
    assert [q for _, q in alloc.values()] == [
        '_rjem_rallocx', '_rjem_realloc', '_rjem_mallocx', '_rjem_malloc']
    _, out = tr.bind(*error)
    _, overflow = tr.bind(*out[11])
    _, oom = tr.bind(*out[17])
    assert overflow[25][0] == 0x1680e80 and oom[15][0] == 0x5c827a0
    diagnostic(tr, out[11][0], 14, 28, 5)
    o, s, x, _ = tr.defs[out[11][1]]
    k, y, d = o.relocations(s)[x+7]
    assert (k, d) == (2, -4)
    j, z = o.place((2, y, 0))
    msg = o.section(j)[z:z+17]
    assert msg == b"capacity overflow"
    data(t, ".rodata", overflow[7][0], msg)
    tr.bind(*overflow[25])
    show(tr)


if __name__ == '__main__':
    run()
