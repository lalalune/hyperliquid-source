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
    return mod.decode(lambda va, n: bytes(raw).ljust(16, bytes([0x90]))[va:va + n], 0)
def machine(mod, k=None, zmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (zmm or {}).items(): m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    return m
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
SRC1 = [0, 1, 32768, 65535, 255, 65280, 4660, 43690, 21845, 1, 32769, 32767, 61680, 3855, 57005, 48879, 0, 4369, 8738, 13107, 17476, 21845, 26214, 30583, 34952, 39321, 43690, 48059, 52428, 56797, 61166, 65535]; SRC2 = [65535, 0, 32767, 65535, 65280, 255, 4660, 21845, 43690, 65534, 32768, 32768, 3855, 61680, 8448, 16640, 0, 8738, 17476, 26214, 34952, 43690, 52428, 61166, 4368, 13106, 21844, 30582, 39320, 48058, 56796, 65534]; OLDK = 18446744072193680805
def model(s1, s2, old, mask):
    out = 0
    for lane in range(32):
        bit = (1 if s1[lane] & s2[lane] == 0 else 0) if mask >> lane & 1 else old >> lane & 1
        out |= bit << lane
    return out
class MaskedReg512BothSrcAbove15DestK(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,178,246,67,38,210],2,18,275),([98,146,134,71,38,255],7,31,503),([98,178,254,65,38,200],1,16,257),([98,178,150,69,38,220],3,20,469),([98,178,158,66,38,251],7,19,450),([98,178,142,68,38,221],3,21,484),([98,178,230,70,38,214],2,22,310),([98,178,246,67,38,201],1,17,275),([98,146,190,65,38,232],5,24,385),([98,178,134,71,38,240],6,16,503),([98,146,222,66,38,229],4,29,322)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vptestnmw", ("k", a), ("x", b), 2, cc, 6))
                base = [98,178,246,67,38,210]; bad = []
                for idx, val in [(1,50),(1,242),(1,162),(1,177),(1,179),(1,186),(2,118),(2,242),(2,245),(2,247),(2,244),(3,195),(3,3),(3,35),(3,99),(3,83),(3,75),(3,64),(4,37),(4,39),(4,0),(5,18),(5,82),(5,146),(5,194)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad += [[0x66] + base, [0x48] + base, [0xF3] + base]
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFFFFFF, 0xAAAAAAAA, 0x55555555, 0x80000001, 0x0F0F0F0F, 0xF0F0F0F0, 0x12345678, 0xFFFFFFFF00000000]:
                    m = machine(mod, k={2: OLDK, 3: mask}, zmm={17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98,178,246,67,38,210]))
                    self.assertEqual(m.k[2], model(SRC1, SRC2, OLDK, mask & 0xFFFFFFFF), hex(mask))
                m = machine(mod, k={7: 0xFFFFFFFF}, zmm={31: pack(SRC1)})
                m.step(dec(mod, [98,146,134,71,38,255])); self.assertEqual(m.k[7], model(SRC1, SRC1, 0xFFFFFFFF, 0xFFFFFFFF))
                m = machine(mod, k={1: 0}, zmm={16: pack(SRC1)})
                m.step(dec(mod, [98,178,254,65,38,200])); self.assertEqual(m.k[1], 0)
                m = machine(mod, k={3: OLDK, 5: 0xAAAAAAAA}, zmm={29: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98,178,150,69,38,220])); self.assertEqual(m.k[3], model(SRC1, SRC2, OLDK, 0xAAAAAAAA))
                m = machine(mod, k={4: OLDK, 2: 0x55555555}, zmm={20: pack(SRC1), 29: pack(SRC2)})
                m.step(dec(mod, [98,146,222,66,38,229])); self.assertEqual(m.k[4], model(SRC1, SRC2, OLDK, 0x55555555))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: OLDK, 3: 0xFFFFFFFF}, zmm={17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98,178,246,67,38,210]))
            self.assertEqual([m.k[2] >> i & 1 for i in (0,1,2,3,4,6)], [1,1,1,0,1,0])
            self.assertEqual(m.k[2] >> 32, 0); self.assertEqual(m.k[2], model(SRC1, SRC2, OLDK, 0xFFFFFFFF))
            m = machine(mod, k={2: OLDK, 3: 0}, zmm={17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98,178,246,67,38,210])); self.assertEqual(m.k[2], OLDK & 0xFFFFFFFF)
            m = machine(mod, k={2: OLDK, 3: 1 << 31}, zmm={17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98,178,246,67,38,210]))
            self.assertEqual(m.k[2] & 0x7FFFFFFF, OLDK & 0x7FFFFFFF); self.assertEqual(m.k[2] >> 32, 0)
if __name__ == "__main__": unittest.main()
