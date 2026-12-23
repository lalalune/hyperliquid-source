"""Interpret the #115 peer arm with a resolved epoch and initialized selector B."""
import importlib.util
from pathlib import Path
import struct

ROOT = Path(__file__).resolve().parents[2]


def load(name):
    path = ROOT / ("RE-008-i3928-" + name + "-emulation") / "emulate.py"
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


w = load("signer-weights")
life = load("lifecycle-body")
vt = w.vt
addr = vt.addr
image = w.load_image()
print(w.SHA256)
assert image.relative()[0x64e8d08] == w.BUILDER[0]
for va in (vt.BODY[0], w.BUILDER[0], 0x368fa30, 0x3676a30, 0x3c35a10, 0x3c377b0):
    print("FDE", *map(hex, image.exact_fde(va)))


def replay(peer, protected, patch=None):
    h = vt.Harness(image, patch)
    m = h.m
    m.real |= set(w.REAL) | set(life.REAL) | {0x3cd6600, 0x4552ba0, 0x3f19d50,
        0x451d7f0, 0x3dbb170, 0x3ced0f0}
    mem = m.memory
    st = h.blob(bytes(0x400))
    tr = st + 0x98
    mem.put_bytes(tr + 24, mem.bytes_at(h.tracker({}) + 24, 32))
    target = addr(0x91)
    records = [(0x31, 0x91), (0x41, 0xa1), (0x51, 0xb1), (0x61, 0xc1)]
    recs = [addr(o) + bytes(64) + addr(s) for o, s in records]
    mem.put_bytes(st + 0xd0, h.ring(recs, 112))
    mem.put_bytes(st + 0xf0, h.ring([], 56))
    mem.put_bytes(st + 0x1e8, h.ring([], 56))
    old = (738000, 100, 0)
    mem.put_bytes(st + 0x1a8, h.ring([target + vt.time_bytes(old)], 32))
    rows = [addr(o) + bytes(4) + struct.pack("<QQ", 1, cur)
            for (o, _), cur in zip(records[1:], [100, 1, 1])]
    row = h.blob(bytes(16) + h.ring(rows, 40))

    def epoch(machine):
        machine.regs[w.RAX] = row
        machine.keep_rdx = True
        machine.regs[w.RDX] = row

    m.calls[0x3be6f50] = epoch
    a = h.blob(bytes(32))
    m.slots[0x46f3fc0] = lambda machine: machine.regs.__setitem__(w.RAX, a)
    keys = [addr(0x31 if protected else 0x51), addr(0x41)]
    cell = struct.pack("<QQQQ", w.set_leaf(h, keys), 0, 2, 0)
    original = mem.bytes_at

    def read(va, n):
        off = va - 0x64fdb90
        if 0 <= off and off + n <= len(cell):
            return cell[off:off+n]
        return original(va, n)

    mem.bytes_at = read
    now = h.blob(vt.time_bytes(vt.body.NOW) + bytes(4))
    out = h.blob(bytes(32))
    step = m.step
    weights = []

    def observe(insn):
        if insn.va == 0x3c3c58b:
            rows = h.read_ring(m.regs[w.x86_115.RSP] + 40, 32)
            weights.append({r[:20]: int.from_bytes(r[24:], "little") for r in rows})
        return step(insn)

    m.step = observe
    result = []
    for i, voter in enumerate([0xa1, 0xb1, 0xc1]):
        if peer and i == 1:
            mem.put_bytes(st + 0x180, struct.pack("<QQQ", w.set_leaf(h, [addr(0xa1)]), 0, 1))
        until = (739000, 100 + i, 0)
        act = h.blob(b"\x02" + target + bytes(3) + vt.time_bytes(until) + bytes(12))
        m.seen = set()
        m.run(vt.BODY[0], {w.RDI: out, w.RSI: st, w.RDX: 3, w.RCX: now,
                           vt.R8: h.blob(addr(voter) + bytes(12)), vt.R9: act})
        assert mem.read(out, 2) == 0x1a2
        assert {0x3c3c585, w.BUILDER[0], 0x368fa30} <= m.seen
        root, height, n = struct.unpack("<QQQ", mem.bytes_at(st + 0x180, 24))
        jailed = [k[0] for k in life.jb.read_set_leaf(m, root)] if n else []
        assert height == 0 and len(jailed) == n
        deadlines = h.read_ring(st + 0x1a8, 32)
        assert len(deadlines) == 1 and deadlines[0][:20] == target
        pending = h.read_tracker(tr)
        item = (vt.fmt_pending(pending), jailed, vt.read_time(deadlines[0][20:]),
                0x3676a30 in m.seen, 0x3c35a10 in m.seen)
        print(peer, protected, hex(voter), item)
        result.append(item)
    assert weights == [{addr(k): 333 for k in (0xa1, 0xb1, 0xc1)}] * 3
    print("builder x3", vt.fmt_weights(weights[0]))
    return result


for peer, protected in [(False, True), (True, True), (True, False)]:
    got = replay(peer, protected)
    previous = (738000, 100, 0)
    other = [161] if peer else []
    veto = peer and protected
    assert got == [
        ("91:a1@739000,100,0", [], previous, False, False),
        ("91:a1@739000,100,0+b1@739000,101,0", other, previous, False, False),
        ("-", other if veto else [145] + other,
         previous if veto else (739000, 101, 0), True, True),
    ]
print("control: quorum factor 3 -> 2")
assert replay(True, False, {0x422e3de: 2})[-1][3:] == (False, False)
