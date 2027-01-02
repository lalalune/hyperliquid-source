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
    for i, v in enumerate(vals): out |= (v & ((1 << 32) - 1)) << (32 * i)
    return out
DEST = [0xF0F0F0F0 ^ (i * 0x01010101) for i in range(16)]
SRC1 = [0xCCCCCCCC ^ (i * 0x11111111) for i in range(16)]
SRC2 = [0xAAAAAAAA ^ (i * 0x01010101) for i in range(16)]
DESTB = [0x12345678 + i * 0x0F0F0F0F for i in range(16)]
SRC1B = [0xFEDCBA98 - i * 0x11111111 for i in range(16)]
SRC2B = [0x0F1E2D3C + i * 0x01010101 for i in range(16)]
def model(dest, src1, src2, imm8, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1:
            val = 0
            for bit in range(32):
                idx = (((dest[lane] >> bit) & 1) << 2) | (((src1[lane] >> bit) & 1) << 1) | ((src2[lane] >> bit) & 1)
                val |= ((imm8 >> idx) & 1) << bit
            out.append(val)
        elif z: out.append(0)
        else: out.append(dest[lane] & ((1 << 32) - 1))
    return pack(out)
class MaskedReg512Src2Above15DestSrc1LowImm8(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,179,101,74,37,209,150],2,('x',17),38450),([98,179,101,202,37,209,150],2,('x',17),38458),([98,19,125,207,37,255,232],15,('x',31),59407),([98,179,5,73,37,192,128],0,('x',16),33009),([98,51,85,75,37,204,254],9,('x',20),65107),([98,19,13,205,37,197,106],8,('x',29),27373),([98,179,117,78,37,251,1],7,('x',19),278),([98,179,45,76,37,221,255],3,('x',21),65444),([98,51,77,74,37,230,0],12,('x',22),98),([98,179,109,73,37,201,21],1,('x',17),5409),([98,147,61,73,37,232,195],5,('x',24),50049),([98,51,69,79,37,208,60],10,('x',16),15479)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpternlogd", ("x", a), b, 4, cc, 7))
                base = [98,179,101,74,37,209,150]
                bad = []
                for idx, val in [(1,243),(1,163),(1,178),(1,177),(1,176),(1,187),(1,183),(2,229),(2,97),(2,100),(2,102),(2,103),(3,10),(3,42),(3,106),(3,90),(3,66),(3,72),(4,36),(4,38),(4,0),(5,17),(5,81),(5,145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm8 in [0x96, 0xE8, 0x80, 0xFE, 0x00, 0xFF, 0x01, 0x15, 0x6A, 0xC3]:
                    raw = [98,179,101,74,37,209,imm8]
                    rawz = [98,179,101,202,37,209,imm8]
                    for mask in [0, 0xFFFF, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x3C3C]:
                        m = machine(mod, k={2: mask}, zmm={2: pack(DEST), 3: pack(SRC1), 17: pack(SRC2)})
                        m.step(dec(mod, raw))
                        self.assertEqual(m.zmm[2], model(DEST, SRC1, SRC2, imm8, mask, 0), (hex(imm8), hex(mask)))
                        self.assertEqual(m.xmm[2], model(DEST, SRC1, SRC2, imm8, mask, 0) & ((1 << 128) - 1), (hex(imm8), hex(mask)))
                        m = machine(mod, k={2: mask}, zmm={2: pack(DEST), 3: pack(SRC1), 17: pack(SRC2)})
                        m.step(dec(mod, rawz))
                        self.assertEqual(m.zmm[2], model(DEST, SRC1, SRC2, imm8, mask, 1), (hex(imm8), hex(mask)))
                m = machine(mod, k={7: 0xFFFF}, zmm={15: pack(DESTB), 0: pack(SRC1B), 31: pack(SRC2B)})
                m.step(dec(mod, [98,19,125,207,37,255,232])); self.assertEqual(m.zmm[15], model(DESTB, SRC1B, SRC2B, 0xE8, 0xFFFF, 1))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack(DEST), 15: pack(SRC1), 16: pack(SRC2)})
                m.step(dec(mod, [98,179,5,73,37,192,128])); self.assertEqual(m.zmm[0], model(DEST, SRC1, SRC2, 0x80, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack(DESTB), 5: pack(SRC1B), 20: pack(SRC2B)})
                m.step(dec(mod, [98,51,85,75,37,204,254])); self.assertEqual(m.zmm[9], model(DESTB, SRC1B, SRC2B, 0xFE, 0xAAAA, 0))
                m = machine(mod, k={5: 0xFFFF}, zmm={8: pack(DEST), 14: pack(SRC1), 29: pack(SRC2)})
                m.step(dec(mod, [98,19,13,205,37,197,106])); self.assertEqual(m.zmm[8], model(DEST, SRC1, SRC2, 0x6A, 0xFFFF, 1))
                m = machine(mod, k={2: 0xFFFF}, zmm={3: pack(DEST), 17: pack(SRC2)})
                m.step(dec(mod, [98,179,101,74,37,217,150])); self.assertEqual(m.zmm[3], model(DEST, DEST, SRC2, 0x96, 0xFFFF, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFFFF}, zmm={2: pack(DEST), 3: pack(SRC1), 17: pack(SRC2)})
            m.step(dec(mod, [98,179,101,74,37,209,150]))
            self.assertEqual(m.zmm[2], pack([d ^ s1 ^ s2 for d, s1, s2 in zip(DEST, SRC1, SRC2)]))
            m = machine(mod, k={2: 0xFFFF}, zmm={2: pack(DEST), 3: pack(SRC1), 17: pack(SRC2)})
            m.step(dec(mod, [98,179,101,74,37,209,128]))
            self.assertEqual(m.zmm[2], pack([d & s1 & s2 for d, s1, s2 in zip(DEST, SRC1, SRC2)]))
            m = machine(mod, k={2: 0xFFFF}, zmm={2: pack(DEST), 3: pack(SRC1), 17: pack(SRC2)})
            m.step(dec(mod, [98,179,101,74,37,209,254]))
            self.assertEqual(m.zmm[2], pack([(d | s1 | s2) & ((1 << 32) - 1) for d, s1, s2 in zip(DEST, SRC1, SRC2)]))
            m = machine(mod, k={2: 0}, zmm={2: pack(DEST), 3: pack(SRC1), 17: pack(SRC2)})
            m.step(dec(mod, [98,179,101,74,37,209,150])); self.assertEqual(m.zmm[2], pack(DEST))
            m = machine(mod, k={2: 0}, zmm={2: pack(DEST), 3: pack(SRC1), 17: pack(SRC2)})
            m.step(dec(mod, [98,179,101,202,37,209,150])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0x8000}, zmm={2: pack(DEST), 3: pack(SRC1), 17: pack(SRC2)})
            m.step(dec(mod, [98,179,101,74,37,209,150]))
            self.assertEqual((m.zmm[2] >> 480) & ((1 << 32) - 1), (DEST[15] ^ SRC1[15] ^ SRC2[15]) & ((1 << 32) - 1))
            self.assertEqual(m.zmm[2] & ((1 << 480) - 1), pack(DEST) & ((1 << 480) - 1))
if __name__ == "__main__": unittest.main()
