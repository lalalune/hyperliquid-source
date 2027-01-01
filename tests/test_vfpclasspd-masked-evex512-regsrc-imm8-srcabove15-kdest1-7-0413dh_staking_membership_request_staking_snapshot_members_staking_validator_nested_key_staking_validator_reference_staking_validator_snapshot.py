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
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out
SRC = [9221120237041090561, 0, 9223372036854775808, 9218868437227405312, 18442240474082181120, 1, 13832806255468478464, 9218868437227405313]
SRC2 = [9223372036854775809, 4607182418800017408, 18444492273895866369, 18442240474082181121, 13830554455654793216, 4503599627370495, 9227875636482146303, 4611686018427387904]
def classes_of(bits):
    sign, exp, frac = bits >> 63, bits >> 52 & 0x7FF, bits & ((1 << 52) - 1)
    if exp == 0x7FF and frac: return {0} if frac >> 51 else {7}
    if exp == 0 and not frac: return {2} if sign else {1}
    if exp == 0x7FF: return {4} if sign else {3}
    out = set()
    if exp == 0: out.add(5)
    if sign: out.add(6)
    return out
def model(src, old, mask, imm):
    out = 0
    for lane in range(8):
        computed = 1 if any(imm >> c & 1 for c in classes_of(src[lane])) else 0
        bit = computed if mask >> lane & 1 else old >> lane & 1
        out |= bit << lane
    return out
class MaskedReg512Imm8SrcAbove15KDest(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,179,253,74,102,209,90],2,17,722),([98,179,253,75,102,209,90],2,17,723),([98,147,253,79,102,255,255],7,31,2047),([98,179,253,73,102,200,0],1,16,1),([98,179,253,77,102,220,129],3,20,1037),([98,147,253,78,102,224,60],4,24,486),([98,147,253,74,102,237,165],5,29,1322),([98,179,253,76,102,242,18],6,18,148),([98,147,253,79,102,215,153],2,31,1231),([98,179,253,79,102,201,66],1,17,535),([98,179,253,73,102,248,36],7,16,289),([98,179,253,75,102,222,219],3,22,1755)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vfpclasspd", ("k", a), ("x", b), 8, cc, 7))
                base = [98,179,253,75,102,209,90]
                bad = []
                for idx, val in [(1,243),(1,51),(1,163),(1,178),(1,176),(1,183),(2,125),(2,252),(2,254),(2,255),(2,245),(2,249),(3,203),(3,11),(3,43),(3,107),(3,83),(3,67),(3,72),(4,103),(4,101),(5,17),(5,145),(5,193)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0,255,0xAA,0x55,0x81,0x0F,0xF0,0x3C]:
                    for imm in [0,255,0x01,0x40,0x20,0x5A,0x81]:
                        m = machine(mod, k={2: 0x1A5, 3: mask}, zmm={17: pack(SRC)})
                        m.step(dec(mod, [98,179,253,75,102,209,imm]))
                        self.assertEqual(m.k[2], model(SRC, 0xA5, mask, imm), (hex(mask), hex(imm)))
                        m = machine(mod, k={2: 0x5A, 3: mask}, zmm={17: pack(SRC2)})
                        m.step(dec(mod, [98,179,253,75,102,209,imm]))
                        self.assertEqual(m.k[2], model(SRC2, 0x5A, mask, imm), (hex(mask), hex(imm)))
                # dest aliases writemask: mask read before write
                m = machine(mod, k={2: 0x0F}, zmm={17: pack(SRC)})
                m.step(dec(mod, [98,179,253,74,102,209,255]))
                self.assertEqual(m.k[2], model(SRC, 0x0F, 0x0F, 255))
                m = machine(mod, k={7: 255}, zmm={31: pack(SRC)})
                m.step(dec(mod, [98,147,253,79,102,255,255])); self.assertEqual(m.k[7], 255)
                m = machine(mod, k={1: 0x55}, zmm={16: pack(SRC)})
                m.step(dec(mod, [98,179,253,73,102,200,0])); self.assertEqual(m.k[1], model(SRC, 0, 0x55, 0))
    def test_anchors(self):
        for mod in MODULES:
            # imm 0xFF: every SRC lane is a selected class
            m = machine(mod, k={2: 0, 3: 255}, zmm={17: pack(SRC)})
            m.step(dec(mod, [98,179,253,75,102,209,255])); self.assertEqual(m.k[2], 255)
            # single-class imm bits pick exactly their lane in SRC
            for imm, want in [(0x01,0x01),(0x02,0x02),(0x04,0x04),(0x08,0x08),(0x10,0x10),(0x20,0x20),(0x40,0x40),(0x80,0x80),(0x00,0x00)]:
                m = machine(mod, k={2: 0, 3: 255}, zmm={17: pack(SRC)})
                m.step(dec(mod, [98,179,253,75,102,209,imm])); self.assertEqual(m.k[2], want, hex(imm))
            # SRC2: neg denormal matches bits 5+6, pos normal none,
            # neg QNaN bit0, neg SNaN bit7, -1.0 bit6, max pos
            # denormal bit5, max neg denormal bits 5+6, +2.0 none
            for imm, want in [(0x20,0b01100001),(0x40,0b01010001),(0x01,0b00000100),(0x80,0b00001000),(0xFF,0b01111101)]:
                m = machine(mod, k={2: 0, 3: 255}, zmm={17: pack(SRC2)})
                m.step(dec(mod, [98,179,253,75,102,209,imm])); self.assertEqual(m.k[2], want, hex(imm))
            # merging: mask 0 preserves old low 8, upper zeroed
            m = machine(mod, k={2: 0x1A5, 3: 0}, zmm={17: pack(SRC)})
            m.step(dec(mod, [98,179,253,75,102,209,255])); self.assertEqual(m.k[2], 0xA5)
            # top mask bit only
            m = machine(mod, k={2: 0x7F, 3: 0x80}, zmm={17: pack(SRC)})
            m.step(dec(mod, [98,179,253,75,102,209,0x80])); self.assertEqual(m.k[2], 0xFF)
if __name__ == "__main__": unittest.main()
