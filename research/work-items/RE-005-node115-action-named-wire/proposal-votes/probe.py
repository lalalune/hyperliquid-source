"""Trace the #115 votes ring through the pair serializer."""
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


def run(m, mode, capacity, head, length, room, fault=0, header=False):
    buf, out = pair.setup(m, mode, room, fault)
    st = m.add_region(r.sa_ST_AT, 32)
    for i, v in enumerate([capacity, r.STR_AT, head, length]):
        r.put(st, 8*i, 8, v)
    if not header:
        slots = m.add_region(r.STR_AT, 40*max(1, capacity))
        for i in range(capacity):
            off = 40*i
            slots[off:off+20] = bytes([255-i])*20
            r.put(slots, off+24, 8, 127+i)
            slots[off+32] = i % 3
        original = bytes(slots)
    else:
        m.stops[0x22358de] = "header"
    m.regs[6], m.regs[2] = r.sa_ST_AT, r.SER_AT
    try:
        m.run(VOTES)
    except r.Boundary as stop:
        assert header and stop.args[0] == "header"
        return buf[3:m.load(r.SER_AT+16, 8)].hex()
    assert not header and slots == original
    return pair.result(m, buf, out)


m = Votes(image)
for mode in (0, 1):
    for cap, head, n in [(0,0,0), (5,3,0), (5,4,1), (5,1,3), (5,2,3),
                         (5,3,4), (5,4,5), (15,7,15), (17,15,16)]:
        case = mode, cap, head, n
        wire, status, trace = run(m, *case, 0)
        assert run(m, *case, 2048) == (wire, status, trace)
        assert [a for a, _ in trace] == [r.sa_WS, r.sa_U64]*n
        print("wire", *case, wire.hex())
        if cap == 5:
            for i, (_, end) in enumerate(trace, 1):
                partial, error, calls = run(m, *case, 0, i)
                assert calls == trace[:i] and partial == wire[:end-3]
                print("fault", *case, i, len(partial), error.hex())
for n in [0, 15, 16, 65535, 65536, 0x12345678, 0xffffffff]:
    print("header", n, run(m, 0, n, n//2, n, 8, header=True))

# The alternate representation with no root must ignore stale length.
for mode in (0, 1):
    buf, out = pair.setup(m, mode, 0, 0)
    st = m.add_region(r.sa_ST_AT, 32)
    r.put(st, 0, 8, 2**63)
    r.put(st, 24, 8, 123)
    m.regs[6], m.regs[2] = r.sa_ST_AT, r.SER_AT
    m.run(VOTES)
    wire, _, trace = pair.result(m, buf, out)
    assert wire == b'\x90' and not trace
    print("empty-root", mode, wire.hex())

for site, value in [(0x2235a18, 16), (0x25e7c32, 0x91), (0x228dccf, 0x93)]:
    case = 1, 5, 4, 5, 0
    assert run(Votes(image, {site: value}), *case) != run(Votes(image), *case)
    print("detected", hex(site))


def parent(mode, fault):
    m = Votes(image)
    buf, out = pair.setup(m, mode, 0, fault)
    st = m.add_region(r.sa_ST_AT, 128)
    slots = m.add_region(r.STR_AT, 120)
    for i in range(3):
        slots[40*i:40*i+20] = bytes([255-i])*20
        r.put(slots, 40*i+24, 8, 127+i)
        slots[40*i+32] = i
    for i, value in enumerate([3, r.STR_AT, 2, 3, 256]):
        r.put(st, 48+8*i, 8, value)
    for off in (8, 32):
        r.put(st, off, 8, r.STR_AT)
    st[100:120] = bytes(range(20))

    def end(machine):
        assert machine.regs[8] == r.sa_ST_AT+88
        n = machine.load(r.SER_AT+16, 8)
        machine.store(r.SER_AT, 8, n+1)
        machine.store(r.SER_AT+16, 8, n+1)
        buf[n] = 0xc0
        machine.store(machine.regs[7], 8, r.sa_OK_TRIPLE)

    m.stubs[0x226cf70] = end
    m.regs[6], m.regs[2] = r.sa_ST_AT, r.SER_AT
    m.run(0x241d410)
    return pair.result(m, buf, out)


for mode in (0, 1):
    wire, status, trace = parent(mode, 0)
    print("parent", mode, wire.hex())
    for i in range(3+mode, 9+mode):
        partial, error, calls = parent(mode, i)
        assert calls == trace[:i] and partial == wire[:trace[i-1][1]-3]
        print("propagated", mode, i, len(partial), error.hex())
