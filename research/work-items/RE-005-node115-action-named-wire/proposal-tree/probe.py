"""Compare #115 tree and ring votes through the pair serializer."""
from pathlib import Path
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "proposal-vote-pair"))
import probe as pair

r, image = pair.r, pair.image
VOTES, SEQ, HEADER, END = 0x2d57390, 0x2235830, 0x25e7c10, 0x227e1b0
pair.evidence([VOTES, SEQ, HEADER, END, pair.PAIR, 0x25eab50, 0x241d410, 0x23856c0])


class Votes(pair.Pair):
    def step(self, va):
        # RE-015 lacks two-register IMUL. Flags are dead on both paths.
        if va in (0x223586e, 0x2235876):
            dst = 1 if va == 0x223586e else 2
            assert image.code(va, 4) == bytes([0x48, 0x0f, 0xaf, 0xc6 + dst*8])
            self.regs[dst] = self.regs[dst] * self.regs[6] & r.M64
            return va+4
        return super().step(va)


def run(mode, sizes, ring=False, fault=0, mutation=None, stale=False):
    m = Votes(image, mutation or {})
    buf, out = pair.setup(m, mode, 0, fault)
    st = m.add_region(r.sa_ST_AT, 32)
    n = sum(sizes)+len(sizes)-1
    data = m.add_region(r.STR_AT, 512*(len(sizes)+1))

    def entry(i, key, value):
        data[key:key+20] = bytes([i])*20
        r.put(data, value, 8, 127+i)
        data[value+8] = i % 3

    if ring:
        fields = [n, r.STR_AT, n-1, n]
        for i in range(n):
            off = 40*((i-1) % n)
            entry(i, off, off+24)
    else:
        height = int(len(sizes)>1)
        fields = [2**63, r.STR_AT, height, n+stale]
        r.put(data, 406, 2, len(sizes)-1)
        i = 0
        for j, size in enumerate(sizes):
            base = 512*(j+1) if height else 0
            if height:
                r.put(data, 408+8*j, 8, r.STR_AT+base)
                r.put(data, base+176, 8, r.STR_AT)
                r.put(data, base+404, 2, j)
            r.put(data, base+406, 2, size)
            for k in range(size):
                entry(i, base+184+20*k, base+16*k)
                i += 1
            if j+1 < len(sizes):
                entry(i, 184+20*j, 16*j)
                i += 1
    for j, v in enumerate(fields):
        r.put(st, j*8, 8, v)
    original = bytes(data)
    m.regs[6], m.regs[2] = r.sa_ST_AT, r.SER_AT
    if stale:
        m.stops[0x23858d1] = "exhausted"
    try:
        m.run(VOTES)
    except r.Boundary as stop:
        assert stale and stop.args[0] == "exhausted" and len(m.trace) == 2*n
        print("exhausted", n, hex(0x23858d1))
        return
    assert not stale and data == original
    return pair.result(m, buf, out)


for mode in (0, 1):
    for sizes in [[1], [11], [5,6], [7,7], [8,7], [5,6,7]]:
        case = mode, sizes
        wire, status, trace = run(*case)
        assert run(*case, ring=True) == (wire, status, trace)
        n = sum(sizes)+len(sizes)-1
        assert [a for a, _ in trace] == [r.sa_WS, r.sa_U64]*n
        print("wire", mode, n, wire.hex())
        if len(sizes) == 3:
            for i in (1, 2, 11, 12, 13, 14, 25, 26, 27, 28, 39, 40):
                partial, error, calls = run(*case, fault=i)
                assert calls == trace[:i] and partial == wire[:trace[i-1][1]-3]
                print("fault", mode, i, len(partial), error.hex())
run(0, [5,6], stale=True)
for site, value in [(0x238589b, 0xb9), (0x23858a2, 3), (0x23857f1, 0x98)]:
    assert run(1, [5,6], mutation={site:value}) != run(1, [5,6])
    print("detected", hex(site))
