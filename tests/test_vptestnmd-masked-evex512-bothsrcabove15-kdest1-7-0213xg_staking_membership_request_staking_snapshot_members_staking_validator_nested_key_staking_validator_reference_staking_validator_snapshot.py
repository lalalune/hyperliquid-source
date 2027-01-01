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
SRC1 = [0, 4294967295, 2863311530, 4042322160, 305419896, 1, 2147483648, 252645135, 4294901760, 65535, 1431655765, 2863311530, 0, 7, 3735928559, 16843009]
SRC2 = [4294967295, 0, 1431655765, 252645135, 305419896, 4294967294, 2147483648, 4042322160, 65535, 4294901760, 1431655765, 0, 0, 4294967288, 559038736, 269488144]
def model(s1, s2, mask):
    out = 0
    for lane in range(16):
        if mask >> lane & 1 and s1[lane] & s2[lane] == 0: out |= 1 << lane
    return out
class MaskedReg512BothSrcAbove15KDest(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,178,118,67,39,210],2,18,275),([98,146,6,65,39,255],7,31,497),([98,178,126,71,39,200],1,16,263),([98,178,22,69,39,220],3,20,469),([98,178,30,70,39,227],4,19,454),([98,178,14,66,39,237],5,21,482),([98,178,102,68,39,246],6,22,308),([98,178,118,65,39,201],1,17,273),([98,146,62,71,39,248],7,24,391),([98,178,6,71,39,208],2,16,503),([98,146,94,67,39,245],6,29,323),([98,146,126,65,39,231],4,31,257)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vptestnmd", ("k", a), ("x", b), 4, cc, 6))
                base = [98, 178, 118, 67, 39, 210]
                bad = []
                for idx, val in [(1,50),(1,242),(1,162),(1,177),(1,179),(1,176),(1,186),(1,182),(2,246),(2,114),(2,119),(2,117),(2,116),(3,195),(3,3),(3,35),(3,99),(3,83),(3,75),(3,64),(4,38),(4,40),(4,0),(5,194),(5,146),(5,82),(5,18)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFF, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x3C3C, 0xFFFF0000]:
                    m = machine(mod, k={3: mask, 2: 0xFFFFFFFFFFFFFFFF}, zmm={17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98,178,118,67,39,210]))
                    self.assertEqual(m.k[2], model(SRC1, SRC2, mask), hex(mask))
                m = machine(mod, k={1: 0xFFFF}, zmm={31: pack(SRC1)})
                m.step(dec(mod, [98,146,6,65,39,255]))
                self.assertEqual(m.k[7], model(SRC1, SRC1, 0xFFFF))
                m = machine(mod, k={7: 0x5555}, zmm={16: pack(SRC1)})
                m.step(dec(mod, [98,178,126,71,39,200]))
                self.assertEqual(m.k[1], model(SRC1, SRC1, 0x5555))
                m = machine(mod, k={5: 0xAAAA}, zmm={29: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98,178,22,69,39,220]))
                self.assertEqual(m.k[3], model(SRC1, SRC2, 0xAAAA))
                # dest aliases writemask: mask read first
                m = machine(mod, k={1: 0xFFFF}, zmm={17: pack(SRC1)})
                m.step(dec(mod, [98,178,118,65,39,201]))
                self.assertEqual(m.k[1], model(SRC1, SRC1, 0xFFFF))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: 0xFFFF, 2: 0xFFFFFFFFFFFFFFFF}, zmm={17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98,178,118,67,39,210]))
            self.assertEqual(m.k[2], model(SRC1, SRC2, 0xFFFF))
            self.assertTrue(m.k[2] & 1)        # 0 & all-ones == 0
            self.assertTrue(m.k[2] >> 1 & 1)   # all-ones & 0 == 0
            self.assertTrue(m.k[2] >> 2 & 1)   # AAAA & 5555 == 0
            self.assertFalse(m.k[2] >> 4 & 1)  # identical nonzero
            self.assertTrue(m.k[2] >> 5 & 1)   # 1 & ...FE == 0
            self.assertTrue(m.k[2] >> 12 & 1)  # 0 & 0 == 0
            self.assertEqual(m.k[2] >> 16, 0)
            m = machine(mod, k={3: 0, 2: 0xFFFF}, zmm={17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98,178,118,67,39,210])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={3: 0x8000}, zmm={17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98,178,118,67,39,210]))
            self.assertEqual(m.k[2], model(SRC1, SRC2, 0x8000))
if __name__ == "__main__": unittest.main()
