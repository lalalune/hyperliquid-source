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
def pack_f64(vals):
    out = 0
    for i, v in enumerate(vals): out |= struct.unpack("<Q", struct.pack("<d", v))[0] << (64 * i)
    return out
def lanes_f64(packed):
    return [struct.unpack("<d", struct.pack("<Q", (packed >> (64 * i)) & ((1 << 64) - 1)))[0] for i in range(8)]
SRC1 = [1.5, -2.0, 0.5, 3.25, -0.75, 10.0, 0.125, -4.5]
SRC2 = [0.25, -1.5, 5.0, -2.75, 1.125, 7.5, -3.0, 0.5]
SRC2B = [-0.5, 4.25, 1.0, 0.375, -6.0, 2.5, 9.75, -1.25]
OLD = [2.0, 3.5, -8.0, 4.0, 16.0, -0.5, 64.0, 2.25]
def fma(a, b, c):
    if not (math.isfinite(a) and math.isfinite(b) and math.isfinite(c)): return a * b + c
    exact = Fraction(a) * Fraction(b) + Fraction(c)
    if exact == 0: return -0.0 if (a * b == 0 and math.copysign(1.0, a) * math.copysign(1.0, b) < 0 and c == 0 and math.copysign(1.0, c) < 0) else 0.0
    try: return float(exact)
    except OverflowError: return math.inf if exact > 0 else -math.inf
def model(src1, old, src2, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append(fma(src1[lane], old[lane], src2[lane] if lane % 2 == 0 else -src2[lane]))
        elif z: out.append(0.0)
        else: out.append(old[lane])
    return pack_f64(out)
ALL = 0xFF
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 178, 229, 74, 167, 209], 2, ('x', 17), 50), ([98, 178, 229, 202, 167, 209], 2, ('x', 17), 58), ([98, 18, 253, 207, 167, 255], 15, ('x', 31), 15), ([98, 178, 133, 73, 167, 192], 0, ('x', 16), 241), ([98, 50, 213, 75, 167, 204], 9, ('x', 20), 83), ([98, 18, 141, 205, 167, 197], 8, ('x', 29), 237), ([98, 178, 245, 78, 167, 251], 7, ('x', 19), 22), ([98, 178, 173, 76, 167, 221], 3, ('x', 21), 164), ([98, 50, 205, 74, 167, 230], 12, ('x', 22), 98), ([98, 178, 237, 73, 167, 201], 1, ('x', 17), 33), ([98, 146, 189, 73, 167, 232], 5, ('x', 24), 129), ([98, 50, 197, 79, 167, 208], 10, ('x', 16), 119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vfmsubadd213pd", ("x", a), b, 8, cc, 6))
                base = [98,178,229,74,167,209]
                bad = []
                for idx, val in [(1,242),(1,177),(1,179),(1,162),(1,182),(2,101),(2,225),(2,228),(2,230),(2,231),(3,10),(3,42),(3,106),(3,90),(3,66),(3,72),(4,166),(4,169),(4,170),(4,171),(4,0),(5,81),(5,145),(5,17)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack_f64(OLD), 3: pack_f64(SRC1), 17: pack_f64(SRC2)})
                    m.step(dec(mod, [98,178,229,74,167,209]))
                    self.assertEqual(m.zmm[2], model(SRC1, OLD, SRC2, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, OLD, SRC2, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack_f64(OLD), 3: pack_f64(SRC1), 17: pack_f64(SRC2)})
                    m.step(dec(mod, [98,178,229,202,167,209]))
                    self.assertEqual(m.zmm[2], model(SRC1, OLD, SRC2, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack_f64(OLD), 0: pack_f64(SRC1), 31: pack_f64(SRC2B)})
                m.step(dec(mod, [98,18,253,207,167,255])); self.assertEqual(m.zmm[15], model(SRC1, OLD, SRC2B, ALL, 1))
                m = machine(mod, k={1: 0x55}, zmm={0: pack_f64(OLD), 15: pack_f64(SRC1), 16: pack_f64(SRC2)})
                m.step(dec(mod, [98,178,133,73,167,192])); self.assertEqual(m.zmm[0], model(SRC1, OLD, SRC2, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack_f64(OLD), 5: pack_f64(SRC1), 20: pack_f64(SRC2B)})
                m.step(dec(mod, [98,50,213,75,167,204])); self.assertEqual(m.zmm[9], model(SRC1, OLD, SRC2B, 0xAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack_f64(OLD), 14: pack_f64(SRC1), 29: pack_f64(SRC2)})
                m.step(dec(mod, [98,18,141,205,167,197])); self.assertEqual(m.zmm[8], model(SRC1, OLD, SRC2, ALL, 1))
                # dest aliases first source (zmm3): old dest is SRC1, read before write
                m = machine(mod, k={2: ALL}, zmm={3: pack_f64(SRC1), 17: pack_f64(SRC2)})
                m.step(dec(mod, [98,178,229,74,167,217])); self.assertEqual(m.zmm[3], model(SRC1, SRC1, SRC2, ALL, 0))
                m = machine(mod, k={2: 0xAA}, zmm={3: pack_f64(SRC1), 17: pack_f64(SRC2)})
                m.step(dec(mod, [98,178,229,74,167,217])); self.assertEqual(m.zmm[3], model(SRC1, SRC1, SRC2, 0xAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            # hand-computed exact lanes: even SRC1*OLD+SRC2, odd SRC1*OLD-SRC2
            m = machine(mod, k={2: ALL}, zmm={2: pack_f64(OLD), 3: pack_f64(SRC1), 17: pack_f64(SRC2)})
            m.step(dec(mod, [98,178,229,74,167,209]))
            self.assertEqual(lanes_f64(m.zmm[2]), [3.25, -5.5, 1.0, 15.75, -10.875, -12.5, 5.0, -10.625])
            m = machine(mod, k={2: 0}, zmm={2: pack_f64(OLD), 3: pack_f64(SRC1), 17: pack_f64(SRC2)})
            m.step(dec(mod, [98,178,229,74,167,209])); self.assertEqual(m.zmm[2], pack_f64(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack_f64(OLD), 3: pack_f64(SRC1), 17: pack_f64(SRC2)})
            m.step(dec(mod, [98,178,229,202,167,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xAA}, zmm={2: pack_f64(OLD), 3: pack_f64(SRC1), 17: pack_f64(SRC2)})
            m.step(dec(mod, [98,178,229,74,167,209]))
            self.assertEqual(lanes_f64(m.zmm[2]), [OLD[0], -5.5, OLD[2], 15.75, OLD[4], -12.5, OLD[6], -10.625])
            m = machine(mod, k={2: 1 << 7}, zmm={2: pack_f64(OLD), 3: pack_f64(SRC1), 17: pack_f64(SRC2)})
            m.step(dec(mod, [98,178,229,74,167,209]))
            self.assertEqual(lanes_f64(m.zmm[2])[7], -10.625)
            self.assertEqual(lanes_f64(m.zmm[2])[:7], OLD[:7])
            # fused single rounding: (1+2^-27)^2 + (-(1+2^-26)) = 2^-54 exactly
            # on even lane 0, where a separately rounded multiply then add would give 0
            a = 1.0 + 2.0 ** -27
            src1 = [a] + [0.0] * 7; old = [a] + [0.0] * 7; src2 = [-(1.0 + 2.0 ** -26)] + [0.0] * 7
            m = machine(mod, k={2: 1}, zmm={2: pack_f64(old), 3: pack_f64(src1), 17: pack_f64(src2)})
            m.step(dec(mod, [98,178,229,74,167,209]))
            self.assertEqual(lanes_f64(m.zmm[2])[0], 2.0 ** -54)
            self.assertEqual(lanes_f64(m.zmm[2])[1:], [0.0] * 7)
            # infinity lane propagates
            src1 = [math.inf] + [1.0] * 7
            m = machine(mod, k={2: ALL}, zmm={2: pack_f64([2.0] * 8), 3: pack_f64(src1), 17: pack_f64([1.0] * 8)})
            m.step(dec(mod, [98,178,229,74,167,209]))
            self.assertEqual(lanes_f64(m.zmm[2])[0], math.inf)
            self.assertEqual(lanes_f64(m.zmm[2])[1:], [1.0, 3.0, 1.0, 3.0, 1.0, 3.0, 1.0])
if __name__ == "__main__": unittest.main()
