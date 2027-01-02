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
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
SRC2 = [0x3F800000 + i * 0x01010101 for i in range(16)]
SRC2B = [0xBF800000 - i * 0x00110011 for i in range(16)]
OLD = [0xDEADBEEF ^ (i * 0x11111111) for i in range(16)]
SRC1 = [0, 0x80000000, 0x3F800000, 0xBF800000, 0x7F800000, 0xFF800000, 0x7FC00000, 0x00000001, 0x7F7FFFFF, 0x00800000, 0xFFFFFFFF, 0x12345678, 0x9ABCDEF0, 0x55555555, 0xAAAAAAAA, 0x01020304]
def model(src2, src1, mask, z):
    return pack([src2[l] if mask >> l & 1 else (0 if z else src1[l]) for l in range(16)])
ALL = (1 << 16) - 1
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,178,101,74,101,209],2,('x',17),50),([98,178,101,202,101,209],2,('x',17),58),([98,18,125,207,101,255],15,('x',31),15),([98,178,5,73,101,192],0,('x',16),241),([98,50,85,75,101,204],9,('x',20),83),([98,18,13,205,101,197],8,('x',29),237),([98,178,117,78,101,251],7,('x',19),22),([98,178,45,76,101,221],3,('x',21),164),([98,50,77,74,101,230],12,('x',22),98),([98,178,109,73,101,201],1,('x',17),33),([98,146,61,73,101,232],5,('x',24),129),([98,50,69,79,101,208],10,('x',16),119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vblendmps", ("x", a), b, 4, cc, 6))
                base = [98,178,101,74,101,209]
                bad = []
                for idx, val in [(1,242),(1,177),(1,179),(1,162),(1,182),(2,229),(2,97),(2,100),(2,102),(2,103),(3,10),(3,42),(3,106),(3,90),(3,66),(3,72),(4,102),(4,103),(4,0),(5,81),(5,145),(5,17)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, (1 << 15) | 1, 0xF, 0xF << 12, 0xF0F0]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(SRC1), 17: pack(SRC2)})
                    m.step(dec(mod, [98,178,101,74,101,209]))
                    self.assertEqual(m.zmm[2], model(SRC2, SRC1, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC2, SRC1, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(SRC1), 17: pack(SRC2)})
                    m.step(dec(mod, [98,178,101,202,101,209]))
                    self.assertEqual(m.zmm[2], model(SRC2, SRC1, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack(OLD), 0: pack(SRC1), 31: pack(SRC2B)})
                m.step(dec(mod, [98,18,125,207,101,255])); self.assertEqual(m.zmm[15], model(SRC2B, SRC1, ALL, 1))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack(OLD), 15: pack(SRC1), 16: pack(SRC2)})
                m.step(dec(mod, [98,178,5,73,101,192])); self.assertEqual(m.zmm[0], model(SRC2, SRC1, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack(OLD), 5: pack(SRC1), 20: pack(SRC2B)})
                m.step(dec(mod, [98,50,85,75,101,204])); self.assertEqual(m.zmm[9], model(SRC2B, SRC1, 0xAAAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack(OLD), 14: pack(SRC1), 29: pack(SRC2)})
                m.step(dec(mod, [98,18,13,205,101,197])); self.assertEqual(m.zmm[8], model(SRC2, SRC1, ALL, 1))
                m = machine(mod, k={2: 0xAAAA}, zmm={3: pack(SRC1), 17: pack(SRC2)})
                m.step(dec(mod, [98,178,101,74,101,217])); self.assertEqual(m.zmm[3], model(SRC2, SRC1, 0xAAAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(SRC1), 17: pack(SRC2)})
            m.step(dec(mod, [98,178,101,74,101,209])); self.assertEqual(m.zmm[2], pack(SRC2))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(SRC1), 17: pack(SRC2)})
            m.step(dec(mod, [98,178,101,74,101,209])); self.assertEqual(m.zmm[2], pack(SRC1))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(SRC1), 17: pack(SRC2)})
            m.step(dec(mod, [98,178,101,202,101,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xAAAA}, zmm={2: pack(OLD), 3: pack(SRC1), 17: pack(SRC2)})
            m.step(dec(mod, [98,178,101,74,101,209]))
            lanes = [(m.zmm[2] >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
            self.assertEqual(lanes[:4], [SRC1[0], SRC2[1], SRC1[2], SRC2[3]])
            m = machine(mod, k={2: 1 << 15}, zmm={2: pack(OLD), 3: pack(SRC1), 17: pack(SRC2)})
            m.step(dec(mod, [98,178,101,74,101,209]))
            self.assertEqual((m.zmm[2] >> 480) & 0xFFFFFFFF, SRC2[15])
            self.assertEqual(m.zmm[2] & ((1 << 480) - 1), pack(SRC1) & ((1 << 480) - 1))
if __name__ == "__main__": unittest.main()
