import math, struct, sys, unittest
from fractions import Fraction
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
    for i, v in enumerate(vals):
        out |= struct.unpack("<Q", struct.pack("<d", v))[0] << (64 * i)
    return out
OLD = [2.0, -3.5, 0.25, 1.5, -0.75, 10.0, 1.0000000000000002, -123.456]
SRC1 = [1.0, 0.5, -2.25, 3.0, 0.125, -7.5, -1.0, 0.001]
SRC2 = [3.0, 2.0, 4.0, -1.5, 8.0, 0.1, 0.9999999999999999, -2.5]
SRC2B = [-1.0, 0.25, 16.0, 2.5, -4.0, 3.75, 1.5, 100.0]
def fma(a, b, c):
    exact = Fraction(a) * Fraction(b) + Fraction(c)
    return float(exact) if exact != 0 else 0.0
def model(old, src1, src2, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append(fma(old[lane], src2[lane], -src1[lane] if lane % 2 == 0 else src1[lane]))
        elif z: out.append(0.0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 178, 229, 74, 150, 209], 2, ('x', 17), 50), ([98, 178, 229, 202, 150, 209], 2, ('x', 17), 58), ([98, 18, 253, 207, 150, 255], 15, ('x', 31), 15), ([98, 178, 133, 73, 150, 192], 0, ('x', 16), 241), ([98, 50, 213, 75, 150, 204], 9, ('x', 20), 83), ([98, 18, 141, 205, 150, 197], 8, ('x', 29), 237), ([98, 178, 245, 78, 150, 251], 7, ('x', 19), 22), ([98, 178, 173, 76, 150, 221], 3, ('x', 21), 164), ([98, 50, 205, 74, 150, 230], 12, ('x', 22), 98), ([98, 178, 237, 73, 150, 201], 1, ('x', 17), 33), ([98, 146, 189, 73, 150, 232], 5, ('x', 24), 129), ([98, 50, 197, 79, 150, 208], 10, ('x', 16), 119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vfmaddsub132pd", ("x", a), b, 8, cc, 6))
                base = [98,178,229,74,150,209]
                bad = []
                for idx, val in [(1,242),(1,177),(1,179),(1,162),(1,182),(2,101),(2,225),(2,228),(2,230),(2,231),(3,10),(3,42),(3,106),(3,90),(3,66),(3,72),(4,101),(4,152),(4,154),(4,0),(4,255),(5,81),(5,145),(5,17)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(SRC1), 17: pack(SRC2)})
                    m.step(dec(mod, [98,178,229,74,150,209]))
                    self.assertEqual(m.zmm[2], model(OLD, SRC1, SRC2, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(OLD, SRC1, SRC2, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(SRC1), 17: pack(SRC2)})
                    m.step(dec(mod, [98,178,229,202,150,209]))
                    self.assertEqual(m.zmm[2], model(OLD, SRC1, SRC2, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFF}, zmm={15: pack(OLD), 0: pack(SRC1), 31: pack(SRC2B)})
                m.step(dec(mod, [98,18,253,207,150,255])); self.assertEqual(m.zmm[15], model(OLD, SRC1, SRC2B, 0xFF, 1))
                m = machine(mod, k={1: 0x55}, zmm={0: pack(OLD), 15: pack(SRC1), 16: pack(SRC2)})
                m.step(dec(mod, [98,178,133,73,150,192])); self.assertEqual(m.zmm[0], model(OLD, SRC1, SRC2, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack(OLD), 5: pack(SRC1), 20: pack(SRC2B)})
                m.step(dec(mod, [98,50,213,75,150,204])); self.assertEqual(m.zmm[9], model(OLD, SRC1, SRC2B, 0xAA, 0))
                m = machine(mod, k={5: 0xFF}, zmm={8: pack(OLD), 14: pack(SRC1), 29: pack(SRC2)})
                m.step(dec(mod, [98,18,141,205,150,197])); self.assertEqual(m.zmm[8], model(OLD, SRC1, SRC2, 0xFF, 1))
                # dest aliases first source (zmm3): old dest and src1 both read before write
                m = machine(mod, k={2: 0xFF}, zmm={3: pack(OLD), 17: pack(SRC2)})
                m.step(dec(mod, [98,178,229,74,150,217])); self.assertEqual(m.zmm[3], model(OLD, OLD, SRC2, 0xFF, 0))
                m = machine(mod, k={2: 0xAA}, zmm={3: pack(OLD), 17: pack(SRC2)})
                m.step(dec(mod, [98,178,229,74,150,217])); self.assertEqual(m.zmm[3], model(OLD, OLD, SRC2, 0xAA, 0))
                m = machine(mod, k={2: 0x55}, zmm={3: pack(OLD), 17: pack(SRC2)})
                m.step(dec(mod, [98,178,229,202,150,217])); self.assertEqual(m.zmm[3], model(OLD, OLD, SRC2, 0x55, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFF}, zmm={2: pack(OLD), 3: pack(SRC1), 17: pack(SRC2)})
            m.step(dec(mod, [98,178,229,74,150,209]))
            lanes = [struct.unpack("<d", struct.pack("<Q", (m.zmm[2] >> (64 * i)) & ((1 << 64) - 1)))[0] for i in range(8)]
            self.assertEqual(lanes[0], 5.0)   # even: 2*3-1
            self.assertEqual(lanes[1], -6.5)  # odd: -3.5*2+0.5
            self.assertEqual(lanes[2], 3.25)  # even: 0.25*4-(-2.25)
            self.assertEqual(lanes[3], 0.75)  # odd: 1.5*-1.5+3
            self.assertEqual(m.zmm[2], model(OLD, SRC1, SRC2, 0xFF, 0))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(SRC1), 17: pack(SRC2)})
            m.step(dec(mod, [98,178,229,74,150,209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(SRC1), 17: pack(SRC2)})
            m.step(dec(mod, [98,178,229,202,150,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 7}, zmm={2: pack(OLD), 3: pack(SRC1), 17: pack(SRC2)})
            m.step(dec(mod, [98,178,229,74,150,209]))
            self.assertEqual(m.zmm[2] & ((1 << 448) - 1), pack(OLD) & ((1 << 448) - 1))
            self.assertEqual(m.zmm[2] >> 448, model(OLD, SRC1, SRC2, 1 << 7, 0) >> 448)
if __name__ == "__main__": unittest.main()
