"""Enter at CSigner and follow both native history lookups on one wrapped ring."""
import importlib.util
from pathlib import Path
import struct

path = Path(__file__).resolve().parents[2] / "RE-008-i3928-signer-weights-emulation/emulate.py"
spec = importlib.util.spec_from_file_location("weights", path)
w = importlib.util.module_from_spec(spec)
spec.loader.exec_module(w)
spec = importlib.util.spec_from_file_location("life", path.parents[1] / "RE-008-i3928-lifecycle-body-emulation/emulate.py")
life = importlib.util.module_from_spec(spec)
spec.loader.exec_module(life)
vt = w.vt
addr = vt.addr
image = w.load_image()
wrapper, gate, lookup = 0x2b70940, 0x3c3b2b0, 0x3be6f50
print(w.SHA256)
for va in (wrapper, gate, lookup, w.BUILDER[0], vt.BODY[0]):
    print("FDE", *map(hex, image.exact_fde(va)))
assert image.relative()[0x64e7738] == gate
assert image.relative()[0x64e7740] == vt.BODY[0]


def run(patch=None):
    h = vt.Harness(image, patch)
    m = h.m
    m.real |= set(w.REAL) | {gate, lookup, vt.BODY[0], 0x451d7f0, 0x3dbb170,
                             0x3ced0f0, 0x37c5980, 0x3d08df0, 0x392cc20}
    m.real |= set(life.REAL) | {0x3cd6600, 0x4552ba0, 0x3f19d50}
    mem = m.memory
    exchange = h.blob(bytes(0x1200))
    st = exchange + 0xd88
    mem.put_bytes(exchange + 0x60, vt.time_bytes(vt.body.NOW))
    mem.write(exchange + 0xb9a, 1, 4)
    mem.write(st + 0x35c, 1, 1)
    tr = st + 0x98
    mem.put_bytes(tr + 24, mem.bytes_at(h.tracker({}) + 24, 32))
    recs = [addr(i) + bytes(64) + addr(i+10) for i in range(1, 4)]
    mem.put_bytes(st + 0xd0, h.ring(recs, 112))
    mem.put_bytes(st + 0xf0, h.ring([], 56))
    mem.put_bytes(st + 0x1a8, h.ring([], 32))
    mem.put_bytes(st + 0x1e8, h.ring([], 56))
    empty = h.blob(bytes(32))
    m.slots[0x46f3fc0] = lambda machine: machine.regs.__setitem__(w.RAX, empty)

    def value(owners):
        rows = [addr(o) + bytes(4) + struct.pack("<QQ", 1, 100) for o in owners]
        return bytes(16) + h.ring(rows, 40)

    mem.put_bytes(st, value([1]))
    rows = [struct.pack("<Q", key) + value(owners) for key, owners in
            [(1800, [1, 2]), (1801, [2, 3]), (1802, [])]]
    mem.put_bytes(st + 0x48, h.ring(rows, 80, 4, head=3))
    step = m.step
    lookups = []

    def trace(insn):
        if insn.va in (0x3c3b2e7, 0x3c3c562):
            key = m.regs[w.RAX]
            lookups.append(mem.read(key, 8) if key else None)
        return step(insn)

    m.step = trace
    now = vt.time_bytes(vt.body.NOW)
    act = h.blob(bytes([2]) + addr(13) + bytes(3) + now + bytes(12))
    result = []
    for clock, signer in [(1999, 11), (1999, 12), (2000, 11), (2001, 11), (2001, 12), (2002, 11)]:
        mem.write(st + 0x80, 8, clock)
        lookups.clear()
        m.seen = set()
        out = h.blob(bytes(144))
        m.run(wrapper, {w.RDI: out, w.RSI: act, w.RDX: h.blob(addr(signer)), w.RCX: exchange})
        tag = mem.read(out, 1)
        assert tag == 14 or (tag == 15 and mem.read(out + 16, 2) == 153)
        assert {gate, lookup, 0x3c3b302, w.BUILDER[0]} <= m.seen
        votes = h.read_tracker(tr)
        assert set(votes) <= {addr(13)}
        pending = votes.get(addr(13), {})
        assert all(t == vt.body.NOW for t in pending.values())
        row = (tuple(lookups), tag, 0x3c3c585 in m.seen, sorted(k[0] for k in pending))
        deadlines = h.read_ring(st + 0x1a8, 32)
        assert deadlines == ([addr(13) + now] if patch and len(result) >= 4 else [])
        print(clock, signer, row, "dated", len(deadlines))
        result.append(row)
    return result


actual = run()
assert actual == [
    ((None, None), 14, False, []),
    ((None,), 15, False, []),
    ((1800, 1800), 14, True, [11]),
    ((1801,), 15, False, [11]),
    ((1801, 1801), 14, True, [11, 12]),
    ((1802,), 15, False, [11, 12]),
]
print("control: lag 200 -> 201")
changed = run({0x3be6f7f: 0x37})
assert changed[:2] == actual[:2]
assert changed[2] == ((None, None), 14, False, [])
assert changed[3] == actual[2]
