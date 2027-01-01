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
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= struct.unpack("<Q", struct.pack("<d", v))[0] << (64 * i)
    return out
SRC1 = [6.0, -9.0, 1.0, 0.0, float("inf"), -0.0, 123.5, 7.0]
SRC2 = [2.0, 3.0, 4.0, 5.0, 2.0, -2.0, 0.5, 0.0]
OLD = [10.0, 20.0, 30.0, 40.0, 50.0, 60.0, 70.0, 80.0]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1:
            a, b = s1[lane], s2[lane]
            if b == 0.0 and a != 0.0 and a == a: out.append(math.copysign(float("inf"), a) * math.copysign(1.0, b))
            elif b == 0.0: out.append(float("nan"))
            else: out.append(a / b)
        elif z: out.append(0.0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 245, 67, 94, 210], 2, ('x', 18), 275, 6), ([98, 177, 245, 195, 94, 210], 2, ('x', 18), 283, 6), ([98, 17, 133, 199, 94, 255], 15, ('x', 31), 511, 6), ([98, 177, 253, 65, 94, 192], 0, ('x', 16), 257, 6), ([98, 49, 149, 69, 94, 204], 9, ('x', 20), 469, 6), ([98, 17, 189, 194, 94, 196], 8, ('x', 28), 394, 6), ([98, 177, 229, 70, 94, 254], 7, ('x', 22), 310, 6), ([98, 177, 157, 68, 94, 201], 1, ('x', 17), 452, 6), ([98, 17, 253, 193, 94, 247], 14, ('x', 31), 265, 6), ([98, 177, 141, 66, 94, 221], 3, ('x', 21), 482, 6), ([98, 49, 229, 68, 94, 230], 12, ('x', 22), 308, 6), ([98, 145, 189, 67, 94, 232], 5, ('x', 24), 387, 6), ([98, 49, 133, 71, 94, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vdivpd", ("x", a), b, 8, cc, size))
                base = [98, 177, 245, 67, 94, 210]
                bad = []
                for idx, val in [(1, 161), (1, 178), (1, 176), (1, 179), (1, 241), (1, 181), (1, 185), (2, 117), (2, 244), (2, 246), (2, 247), (2, 241), (3, 64), (3, 3), (3, 35), (3, 83), (3, 75), (4, 93), (4, 95), (4, 64), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={3: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 177, 245, 67, 94, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={3: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 177, 245, 195, 94, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 255}, zmm={15: pack(OLD), 31: pack(SRC1)})
                m.step(dec(mod, [98, 17, 133, 199, 94, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC1, OLD, 255, 1))
                m = machine(mod, k={1: 0x55}, zmm={0: pack(OLD), 16: pack(SRC1)})
                m.step(dec(mod, [98, 177, 253, 65, 94, 192]))
                self.assertEqual(m.zmm[0], model(SRC1, SRC1, OLD, 0x55, 0))
                m = machine(mod, k={5: 0xAA}, zmm={9: pack(OLD), 29: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98, 49, 149, 69, 94, 204]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2, OLD, 0xAA, 0))
                m = machine(mod, k={2: 255}, zmm={8: pack(OLD), 24: pack(SRC1), 28: pack(SRC2)})
                m.step(dec(mod, [98, 17, 189, 194, 94, 196]))
                self.assertEqual(m.zmm[8], model(SRC1, SRC2, OLD, 255, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: 255}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 245, 67, 94, 210]))
            lanes = [struct.unpack("<d", struct.pack("<Q", (m.zmm[2] >> (64 * i)) & ((1 << 64) - 1)))[0] for i in range(8)]
            self.assertEqual(lanes[:4], [3.0, -3.0, 0.25, 0.0])
            self.assertEqual(lanes[4], float("inf"))
            self.assertEqual(lanes[6], 247.0)
            self.assertEqual(lanes[7], float("inf"))
            self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, 255, 0))
            m = machine(mod, k={3: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 245, 67, 94, 210])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={3: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 245, 195, 94, 210])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={3: 128}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 245, 67, 94, 210]))
            self.assertEqual((m.zmm[2] >> 448) & ((1 << 64) - 1), struct.unpack("<Q", struct.pack("<d", float("inf")))[0])
            self.assertEqual(m.zmm[2] & ((1 << 448) - 1), pack(OLD) & ((1 << 448) - 1))
if __name__ == "__main__": unittest.main()
