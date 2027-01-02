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
def f32(x):
    return struct.unpack("<f", struct.pack("<f", x))[0]
def pack_f32(vals):
    out = 0
    for i, v in enumerate(vals):
        out |= struct.unpack("<I", struct.pack("<f", v))[0] << (32 * i)
    return out
SRC1 = [0.5, -1.5, 2.0, -0.25, 1.0, -2.0, 0.0, 3.5, 0.1, -0.2, 1.25, -4.0, 0.75, 2.5, -0.5, 16.0]
SRC2 = [4.0, 2.0, -3.0, 8.0, -1.0, 0.5, 7.0, -2.0, 3.0, 5.0, -0.5, 0.25, 2.0, -1.5, 6.0, 0.125]
SRC2B = [-2.0, 0.5, 1.0, -4.0, 3.0, -1.0, 0.25, 2.0, -5.0, 0.75, 4.0, -2.5, 1.5, 0.5, -3.0, 8.0]
OLD = [1.0, 0.5, -1.0, 2.0, -3.0, 4.0, 0.25, -0.5, 1.5, -2.5, 0.0, 3.0, -1.25, 2.25, 5.0, -4.0]
def _fma(x, y, c):
    if math.isfinite(x) and math.isfinite(y) and math.isfinite(c):
        exact = Fraction(x) * Fraction(y) + Fraction(c)
        if exact == 0:
            if (x == 0 or y == 0) and c == 0 and (math.copysign(1.0, x) * math.copysign(1.0, y)) < 0 and math.copysign(1.0, c) < 0:
                return -0.0
            return 0.0
        try:
            return float(exact)
        except OverflowError:
            return math.inf if exact > 0 else -math.inf
    return x * y + c
def model(src2, src1, old, mask, z):
    out = 0
    for lane in range(16):
        if mask >> lane & 1:
            val = _fma(f32(src1[lane]), f32(src2[lane]), f32(old[lane]) if lane % 2 == 0 else -f32(old[lane]))
            try:
                bits = struct.unpack("<I", struct.pack("<f", val))[0]
            except OverflowError:
                bits = 0xFF800000 if val < 0 else 0x7F800000
        elif z:
            bits = 0
        else:
            bits = struct.unpack("<I", struct.pack("<f", old[lane]))[0]
        out |= bits << (32 * lane)
    return out
ALL = (1 << 16) - 1
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,178,101,74,183,209], 2, ("x",17), 50), ([98,178,101,202,183,209], 2, ("x",17), 58), ([98,18,125,207,183,255], 15, ("x",31), 15), ([98,178,5,73,183,192], 0, ("x",16), 241), ([98,50,85,75,183,204], 9, ("x",20), 83), ([98,18,13,205,183,197], 8, ("x",29), 237), ([98,178,117,78,183,251], 7, ("x",19), 22), ([98,178,45,76,183,221], 3, ("x",21), 164), ([98,50,77,74,183,230], 12, ("x",22), 98), ([98,178,109,73,183,201], 1, ("x",17), 33), ([98,146,61,73,183,232], 5, ("x",24), 129), ([98,50,69,79,183,208], 10, ("x",16), 119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vfmsubadd231ps", ("x", a), b, 4, cc, 6))
                base = [98,178,101,74,183,209]
                bad = []
                for idx, val in [(1,242),(1,177),(1,179),(1,162),(1,182),(2,229),(2,100),(2,102),(2,97),(3,10),(3,42),(3,90),(3,66),(3,72),(4,185),(4,187),(4,0),(5,81),(5,145),(5,17)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, (1 << 15) | 1, 0xFF, 0xFF00, 0x0F0F]:
                    m = machine(mod, k={2: mask}, zmm={2: pack_f32(OLD), 3: pack_f32(SRC1), 17: pack_f32(SRC2)})
                    m.step(dec(mod, [98,178,101,74,183,209]))
                    self.assertEqual(m.zmm[2], model(SRC2, SRC1, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC2, SRC1, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack_f32(OLD), 3: pack_f32(SRC1), 17: pack_f32(SRC2)})
                    m.step(dec(mod, [98,178,101,202,183,209]))
                    self.assertEqual(m.zmm[2], model(SRC2, SRC1, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack_f32(OLD), 0: pack_f32(SRC1), 31: pack_f32(SRC2B)})
                m.step(dec(mod, [98,18,125,207,183,255])); self.assertEqual(m.zmm[15], model(SRC2B, SRC1, OLD, ALL, 1))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack_f32(OLD), 15: pack_f32(SRC1), 16: pack_f32(SRC2)})
                m.step(dec(mod, [98,178,5,73,183,192])); self.assertEqual(m.zmm[0], model(SRC2, SRC1, OLD, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack_f32(OLD), 5: pack_f32(SRC1), 20: pack_f32(SRC2B)})
                m.step(dec(mod, [98,50,85,75,183,204])); self.assertEqual(m.zmm[9], model(SRC2B, SRC1, OLD, 0xAAAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack_f32(OLD), 14: pack_f32(SRC1), 29: pack_f32(SRC2)})
                m.step(dec(mod, [98,18,13,205,183,197])); self.assertEqual(m.zmm[8], model(SRC2, SRC1, OLD, ALL, 1))
                # dest aliases first source (zmm3): old dest is also src1, read before write
                m = machine(mod, k={2: ALL}, zmm={3: pack_f32(SRC1), 17: pack_f32(SRC2)})
                m.step(dec(mod, [98,178,101,74,183,217])); self.assertEqual(m.zmm[3], model(SRC2, SRC1, SRC1, ALL, 0))
                m = machine(mod, k={2: 0xAAAA}, zmm={3: pack_f32(SRC1), 17: pack_f32(SRC2)})
                m.step(dec(mod, [98,178,101,74,183,217])); self.assertEqual(m.zmm[3], model(SRC2, SRC1, SRC1, 0xAAAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack_f32(OLD), 3: pack_f32(SRC1), 17: pack_f32(SRC2)})
            m.step(dec(mod, [98,178,101,74,183,209]))
            lanes = struct.unpack("<16f", m.zmm[2].to_bytes(64, "little"))
            self.assertEqual(lanes[:4], (3.0, -3.5, -7.0, -4.0))
            m = machine(mod, k={2: 0}, zmm={2: pack_f32(OLD), 3: pack_f32(SRC1), 17: pack_f32(SRC2)})
            m.step(dec(mod, [98,178,101,74,183,209])); self.assertEqual(m.zmm[2], pack_f32(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack_f32(OLD), 3: pack_f32(SRC1), 17: pack_f32(SRC2)})
            m.step(dec(mod, [98,178,101,202,183,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xAAAA}, zmm={2: pack_f32(OLD), 3: pack_f32(SRC1), 17: pack_f32(SRC2)})
            m.step(dec(mod, [98,178,101,74,183,209]))
            lanes = struct.unpack("<16f", m.zmm[2].to_bytes(64, "little"))
            self.assertEqual(lanes[:4], (OLD[0], -3.5, OLD[2], -4.0))
            m = machine(mod, k={2: 1 << 15}, zmm={2: pack_f32(OLD), 3: pack_f32(SRC1), 17: pack_f32(SRC2)})
            m.step(dec(mod, [98,178,101,74,183,209]))
            self.assertEqual(struct.unpack("<f", (m.zmm[2] >> 480).to_bytes(4, "little"))[0], 6.0)
            self.assertEqual(m.zmm[2] & ((1 << 480) - 1), pack_f32(OLD) & ((1 << 480) - 1))
            big1 = [3e38] + [0.0] * 15; big2 = [2.0] + [0.0] * 15; zero = [0.0] * 16
            m = machine(mod, k={2: 1}, zmm={2: pack_f32(zero), 3: pack_f32(big1), 17: pack_f32(big2)})
            m.step(dec(mod, [98,178,101,74,183,209]))
            self.assertEqual(m.zmm[2] & 0xFFFFFFFF, 0x7F800000)
            negzero1 = [0.0, -0.0] + [0.0] * 14; poszero = [0.0] * 16
            m = machine(mod, k={2: 2}, zmm={2: pack_f32(poszero), 3: pack_f32(negzero1), 17: pack_f32(big2)})
            m.step(dec(mod, [98,178,101,74,183,209]))
            self.assertEqual((m.zmm[2] >> 32) & 0xFFFFFFFF, 0x80000000)
if __name__ == "__main__": unittest.main()
