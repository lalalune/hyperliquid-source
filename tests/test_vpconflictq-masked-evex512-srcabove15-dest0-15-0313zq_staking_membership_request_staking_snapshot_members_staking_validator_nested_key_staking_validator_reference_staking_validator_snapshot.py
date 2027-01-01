import sys, unittest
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
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out
SRC = [10, 20, 10, 30, 20, 10, 40, 30]
OLD = [11529215046068469760, 11529215046068469761, 11529215046068469762, 11529215046068469763, 11529215046068469764, 11529215046068469765, 11529215046068469766, 11529215046068469767]
def model(src, old, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append(sum(1 << j for j in range(lane) if src[lane] == src[j]))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512SrcAbove15Dest0_15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 253, 75, 196, 210], 2, ('x', 18), 3, 6), ([98, 178, 253, 203, 196, 210], 2, ('x', 18), 11, 6), ([98, 18, 253, 207, 196, 255], 15, ('x', 31), 15, 6), ([98, 178, 253, 73, 196, 192], 0, ('x', 16), 1, 6), ([98, 50, 253, 75, 196, 204], 9, ('x', 20), 3, 6), ([98, 18, 253, 205, 196, 197], 8, ('x', 29), 13, 6), ([98, 178, 253, 78, 196, 251], 7, ('x', 19), 6, 6), ([98, 178, 253, 76, 196, 221], 3, ('x', 21), 4, 6), ([98, 50, 253, 74, 196, 230], 12, ('x', 22), 2, 6), ([98, 178, 253, 73, 196, 201], 1, ('x', 17), 1, 6), ([98, 146, 253, 73, 196, 232], 5, ('x', 24), 1, 6), ([98, 50, 253, 79, 196, 208], 10, ('x', 16), 7, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpconflictq", ("x", a), b, 8, cc, size))
                base = [98, 178, 253, 75, 196, 210]
                bad = []
                for idx, val in [(1, 162), (1, 242), (1, 177), (1, 179), (1, 182), (1, 186), (2, 125), (2, 254), (2, 255), (2, 252), (2, 245), (2, 249), (3, 11), (3, 43), (3, 107), (3, 91), (3, 67), (3, 72), (4, 195), (4, 197), (4, 0), (4, 68), (5, 146), (5, 18), (5, 82)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={3: mask}, zmm={2: pack(OLD), 18: pack(SRC)})
                    m.step(dec(mod, [98, 178, 253, 75, 196, 210]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={3: mask}, zmm={2: pack(OLD), 18: pack(SRC)})
                    m.step(dec(mod, [98, 178, 253, 203, 196, 210]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 255}, zmm={15: pack(OLD), 31: pack(SRC)})
                m.step(dec(mod, [98, 18, 253, 207, 196, 255]))
                self.assertEqual(m.zmm[15], model(SRC, OLD, 255, 1))
                m = machine(mod, k={1: 0x55}, zmm={0: pack(OLD), 16: pack(SRC)})
                m.step(dec(mod, [98, 178, 253, 73, 196, 192]))
                self.assertEqual(m.zmm[0], model(SRC, OLD, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack(OLD), 20: pack(SRC)})
                m.step(dec(mod, [98, 50, 253, 75, 196, 204]))
                self.assertEqual(m.zmm[9], model(SRC, OLD, 0xAA, 0))
                m = machine(mod, k={5: 0x0F}, zmm={8: pack(OLD), 29: pack(SRC)})
                m.step(dec(mod, [98, 18, 253, 205, 196, 197]))
                self.assertEqual(m.zmm[8], model(SRC, OLD, 0x0F, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: 255}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 178, 253, 75, 196, 210]))
            self.assertEqual(m.zmm[2], pack([0, 0, 1, 0, 2, 5, 0, 8]))
            m = machine(mod, k={3: 0}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 178, 253, 75, 196, 210])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={3: 0}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 178, 253, 203, 196, 210])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={3: 255}, zmm={2: pack(OLD), 18: pack([7] * 8)})
            m.step(dec(mod, [98, 178, 253, 75, 196, 210]))
            self.assertEqual(m.zmm[2], pack([0, 1, 3, 7, 15, 31, 63, 127]))
            m = machine(mod, k={3: 255}, zmm={2: pack(OLD), 18: pack([5, 6, 7, 8, 9, 10, 11, 12])})
            m.step(dec(mod, [98, 178, 253, 75, 196, 210]))
            self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={3: 1}, zmm={2: pack(OLD), 18: pack([9] * 8)})
            m.step(dec(mod, [98, 178, 253, 75, 196, 210]))
            self.assertEqual(m.zmm[2] & 0xFFFFFFFFFFFFFFFF, 0)
            self.assertEqual(m.zmm[2] >> 64, pack(OLD) >> 64)
            m = machine(mod, k={3: 128}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 178, 253, 203, 196, 210]))
            self.assertEqual(m.zmm[2], 8 << (64 * 7))
if __name__ == "__main__": unittest.main()
