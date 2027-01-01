import math, struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
MODULES = [staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115]
class FakeMemory:
    def __init__(self): self.mem = {}
    def write(self, addr, count, value):
        for i in range(count): self.mem[addr + i] = (value >> (8 * i)) & 0xFF
    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0) for i in range(count)), "little")
def dec(mod, raw):
    data = bytes(raw).ljust(16, bytes([0x90]))
    return mod.decode(lambda va, n: data[va:va + n], 0)
def machine(mod, k=None, zmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (zmm or {}).items():
        m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    return m
def dbits(x): return struct.unpack("<Q", struct.pack("<d", x))[0]
def packq(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out
SRC = [dbits(x) for x in [0.0, 1.0, 4.0, 9.0, 16.0, 25.0, 36.0, 49.0]]
ROOTS = [dbits(float(i)) for i in range(8)]
OLD = [dbits(100.0 + i) for i in range(8)]
def model(src, old, mask, z):
    out = []
    for lane in range(8):
        bits = src[lane]
        val = struct.unpack("<d", struct.pack("<Q", bits))[0]
        if mask >> lane & 1:
            if val != val: out.append(bits | (1 << 51))
            elif val < 0: out.append(0xFFF8000000000000)
            else: out.append(dbits(math.sqrt(val)))
        elif z: out.append(0)
        else: out.append(old[lane])
    return packq(out)
class MaskedReg512SrcAbove15Dest0_15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 253, 74, 81, 209], 2, ('x', 17), 2, 6), ([98, 177, 253, 202, 81, 209], 2, ('x', 17), 10, 6), ([98, 17, 253, 207, 81, 255], 15, ('x', 31), 15, 6), ([98, 177, 253, 73, 81, 192], 0, ('x', 16), 1, 6), ([98, 49, 253, 75, 81, 204], 9, ('x', 20), 3, 6), ([98, 17, 253, 205, 81, 197], 8, ('x', 29), 13, 6), ([98, 177, 253, 78, 81, 251], 7, ('x', 19), 6, 6), ([98, 177, 253, 76, 81, 221], 3, ('x', 21), 4, 6), ([98, 49, 253, 74, 81, 230], 12, ('x', 22), 2, 6), ([98, 177, 253, 73, 81, 201], 1, ('x', 17), 1, 6), ([98, 145, 253, 73, 81, 232], 5, ('x', 24), 1, 6), ([98, 49, 253, 79, 81, 208], 10, ('x', 16), 7, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vsqrtpd", ("x", a), b, 8, cc, size))
                base = [98, 177, 253, 74, 81, 209]
                bad = []
                for idx, val in [(1, 161), (1, 241), (1, 178), (1, 179), (1, 176), (1, 185), (1, 181), (2, 125), (2, 245), (2, 249), (2, 252), (2, 254), (2, 255), (3, 10), (3, 106), (3, 42), (3, 90), (3, 66), (3, 72), (4, 80), (4, 82), (4, 0), (4, 255), (5, 17), (5, 81), (5, 145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={2: mask}, zmm={2: packq(OLD), 17: packq(SRC)})
                    m.step(dec(mod, [98, 177, 253, 74, 81, 209]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: packq(OLD), 17: packq(SRC)})
                    m.step(dec(mod, [98, 177, 253, 202, 81, 209]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 255}, zmm={15: packq(OLD), 31: packq(SRC)})
                m.step(dec(mod, [98, 17, 253, 207, 81, 255]))
                self.assertEqual(m.zmm[15], model(SRC, OLD, 255, 1))
                m = machine(mod, k={1: 0x55}, zmm={0: packq(OLD), 16: packq(SRC)})
                m.step(dec(mod, [98, 177, 253, 73, 81, 192]))
                self.assertEqual(m.zmm[0], model(SRC, OLD, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: packq(OLD), 20: packq(SRC)})
                m.step(dec(mod, [98, 49, 253, 75, 81, 204]))
                self.assertEqual(m.zmm[9], model(SRC, OLD, 0xAA, 0))
                m = machine(mod, k={5: 255}, zmm={8: packq(OLD), 29: packq(SRC)})
                m.step(dec(mod, [98, 17, 253, 205, 81, 197]))
                self.assertEqual(m.zmm[8], model(SRC, OLD, 255, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 255}, zmm={2: packq(OLD), 17: packq(SRC)})
            m.step(dec(mod, [98, 177, 253, 74, 81, 209]))
            lanes = [(m.zmm[2] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)]
            self.assertEqual(lanes, ROOTS)
            m = machine(mod, k={2: 0}, zmm={2: packq(OLD), 17: packq(SRC)})
            m.step(dec(mod, [98, 177, 253, 74, 81, 209])); self.assertEqual(m.zmm[2], packq(OLD))
            m = machine(mod, k={2: 0}, zmm={2: packq(OLD), 17: packq(SRC)})
            m.step(dec(mod, [98, 177, 253, 202, 81, 209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 128}, zmm={2: packq(OLD), 17: packq(SRC)})
            m.step(dec(mod, [98, 177, 253, 74, 81, 209]))
            self.assertEqual((m.zmm[2] >> 448) & ((1 << 64) - 1), dbits(7.0))
            self.assertEqual(m.zmm[2] & ((1 << 448) - 1), packq(OLD) & ((1 << 448) - 1))
            special = [dbits(-4.0), dbits(math.inf), dbits(-0.0), 0x7FF4000000000001, 0x7FF8000000000002, dbits(0.25), dbits(2.0), dbits(144.0)]
            m = machine(mod, k={2: 255}, zmm={2: packq(OLD), 17: packq(special)})
            m.step(dec(mod, [98, 177, 253, 74, 81, 209]))
            lanes = [(m.zmm[2] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)]
            self.assertEqual(lanes, [0xFFF8000000000000, dbits(math.inf), dbits(-0.0), 0x7FFC000000000001, 0x7FF8000000000002, dbits(0.5), dbits(math.sqrt(2.0)), dbits(12.0)])
if __name__ == "__main__": unittest.main()
