import struct, sys, unittest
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
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out
SRC = [4607182418800017408, 4611686018427387904, 4602678819172646912, 13844065254536904704, 0, 9223372036854775808, 9218868437227405312, 18442240474082181120]
SRCB = [9221120237041090561, 9218868437227405313, 1, 2251799813685248, 9218868437227405311, 4503599627370496, 4599075939470750515, 13832806255468478464]
OLD = [1229782938247303441, 2459565876494606882, 3689348814741910323, 4919131752989213764, 6148914691236517205, 7378697629483820646, 8608480567731124087, 9838263505978427528]
def getmant(v, imm):
    sign = v >> 63; exp = (v >> 52) & 0x7FF; frac = v & ((1 << 52) - 1)
    if exp == 0x7FF and frac: return v | (1 << 51)
    sc = (imm >> 2) & 3; interv = imm & 3
    if sign and sc >= 2 and (exp or frac): return 0xFFF8000000000000
    out_sign = sign if sc in (0, 2) else 0
    if exp == 0x7FF or (exp == 0 and frac == 0):
        return out_sign << 63 | 1023 << 52
    if exp:
        out_frac = frac; e = exp - 1023
    else:
        shift = 53 - frac.bit_length()
        out_frac = (frac << shift) & ((1 << 52) - 1); e = -1022 - shift
    kk = -1 if interv == 2 or (interv == 1 and e & 1) or (interv == 3 and out_frac >= (1 << 51)) else 0
    return out_sign << 63 | (1023 + kk) << 52 | out_frac
def model(s, old, mask, z, imm):
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append(getmant(s[lane], imm))
        elif z: out.append(0)
        else: out.append(old[lane] & ((1 << 64) - 1))
    return pack(out)
BASE = [98, 179, 253, 74, 38, 210, 0]
class MaskedReg512SrcAbove15Dest0To15(unittest.TestCase):
    def test_decode(self):
        cases = [([98,179,253,74,38,210,0],2,18,2),([98,179,253,202,38,210,15],2,18,250),([98,19,253,207,38,255,255],15,31,4095),([98,179,253,73,38,192,5],0,16,81),([98,51,253,75,38,204,10],9,20,163),([98,19,253,205,38,197,147],8,29,2365),([98,179,253,78,38,251,39],7,19,630),([98,179,253,76,38,221,108],3,21,1732),([98,51,253,74,38,230,177],12,22,2834),([98,179,253,73,38,201,4],1,17,65),([98,147,253,73,38,232,8],5,24,129),([98,51,253,79,38,208,12],10,16,199)]
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vgetmantpd", ("x", a), ("x", b), 8, cc, 7))
                bad = []
                for idx, val in [(1,243),(1,163),(1,178),(1,177),(1,180),(2,252),(2,254),(2,255),(2,125),(2,245),(2,249),(3,66),(3,82),(3,42),(3,10),(3,106),(3,72),(4,39),(4,37),(4,0),(4,255),(5,18),(5,82),(5,146)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in range(256):
                    raw = list(BASE); raw[6] = imm
                    m = machine(mod, k={2: 0xFF}, zmm={2: pack(OLD), 18: pack(SRC)})
                    m.step(dec(mod, raw))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, 0xFF, 0, imm), hex(imm))
                    m = machine(mod, k={2: 0xFF}, zmm={2: pack(OLD), 18: pack(SRCB)})
                    m.step(dec(mod, raw))
                    self.assertEqual(m.zmm[2], model(SRCB, OLD, 0xFF, 0, imm), hex(imm))
                for mask in [0, 255, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    for imm in [0, 1, 2, 3, 5, 10, 15, 0x93, 0xFF]:
                        raw = list(BASE); raw[6] = imm
                        m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 18: pack(SRC)})
                        m.step(dec(mod, raw))
                        self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 0, imm), (hex(mask), hex(imm)))
                        self.assertEqual(m.xmm[2], model(SRC, OLD, mask, 0, imm) & ((1 << 128) - 1))
                        rawz = list(raw); rawz[3] = 202
                        m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 18: pack(SRCB)})
                        m.step(dec(mod, rawz))
                        self.assertEqual(m.zmm[2], model(SRCB, OLD, mask, 1, imm), (hex(mask), hex(imm)))
                m = machine(mod, k={7: 255}, zmm={15: pack(OLD), 31: pack(SRC)})
                m.step(dec(mod, [98,19,253,207,38,255,255]))
                self.assertEqual(m.zmm[15], model(SRC, OLD, 255, 1, 255))
                m = machine(mod, k={1: 0x55}, zmm={0: pack(OLD), 16: pack(SRCB)})
                m.step(dec(mod, [98,179,253,73,38,192,5]))
                self.assertEqual(m.zmm[0], model(SRCB, OLD, 0x55, 0, 5))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack(OLD), 20: pack(SRC)})
                m.step(dec(mod, [98,51,253,75,38,204,10]))
                self.assertEqual(m.zmm[9], model(SRC, OLD, 0xAA, 0, 10))
    def test_anchors(self):
        for mod in MODULES:
            def run(imm, src=SRC):
                raw = list(BASE); raw[6] = imm
                m = machine(mod, k={2: 255}, zmm={2: pack(OLD), 18: pack(src)})
                m.step(dec(mod, raw))
                return [(m.zmm[2] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)]
            lanes = run(0)
            self.assertEqual(lanes[0], 0x3FF0000000000000)  # getmant(1.0,[1,2)) = 1.0
            self.assertEqual(lanes[1], 0x3FF0000000000000)  # getmant(2.0) = 1.0
            self.assertEqual(lanes[2], 0x3FF0000000000000)  # getmant(0.5) = 1.0
            self.assertEqual(lanes[3], 0xBFF0000000000000)  # getmant(-8.0) = -1.0 sign kept
            self.assertEqual(lanes[4], 0x3FF0000000000000)  # getmant(+0) = 1.0
            self.assertEqual(lanes[5], 0xBFF0000000000000)  # getmant(-0) = -1.0
            self.assertEqual(lanes[6], 0x3FF0000000000000)  # getmant(+Inf) = 1.0
            self.assertEqual(lanes[7], 0xBFF0000000000000)  # getmant(-Inf) = -1.0 sc=0
            self.assertEqual(run(2)[0], 0x3FE0000000000000)  # interval [0.5,1): 0.5
            self.assertEqual(run(4)[3], 0x3FF0000000000000)  # sc=1 sign zero: -8.0 -> 1.0
            self.assertEqual(run(4)[5], 0x3FF0000000000000)  # sc=1: -0 -> 1.0
            self.assertEqual(run(8)[3], 0xFFF8000000000000)  # sc=2: negative nonzero -> -QNaN
            self.assertEqual(run(8)[5], 0xBFF0000000000000)  # sc=2: -0 never NaN -> -1.0
            self.assertEqual(run(8)[7], 0xFFF8000000000000)  # sc=2: -Inf -> -QNaN
            self.assertEqual(run(12)[5], 0x3FF0000000000000)  # sc=3: -0 -> 1.0
            self.assertEqual(run(12)[3], 0xFFF8000000000000)  # sc=3: negative -> -QNaN
            lanesb = run(0, SRCB)
            self.assertEqual(lanesb[0], 0x7FF8000000000001)  # QNaN payload kept
            self.assertEqual(lanesb[1], 0x7FF8000000000001)  # SNaN quieted, payload kept
            self.assertEqual(lanesb[2], 0x3FF0000000000000)  # smallest denormal normalized to 1.0
            self.assertEqual(lanesb[3], 0x3FF0000000000000)  # denormal 2^-1023 -> 1.0
            self.assertEqual(run(1)[1], 0x3FE0000000000000)  # interval [0.5,2): 2.0 exp odd -> 0.5
            self.assertEqual(run(1)[0], 0x3FF0000000000000)  # 1.0 exp even -> 1.0
            self.assertEqual(run(3, SRCB)[7], 0xBFE8000000000000)  # -1.5 sig>=1.5 halved -> -0.75
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, BASE)); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 18: pack(SRC)})
            rawz = list(BASE); rawz[3] = 202
            m.step(dec(mod, rawz)); self.assertEqual(m.zmm[2], 0)
if __name__ == "__main__": unittest.main()
