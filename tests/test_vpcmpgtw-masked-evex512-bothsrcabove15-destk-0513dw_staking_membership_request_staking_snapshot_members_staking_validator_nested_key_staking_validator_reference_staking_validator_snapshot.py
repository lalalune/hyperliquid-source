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
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
SRC1 = [32767, 32768, 65535, 0, 5, 5, 1, 65534, 40013, 52358, 64703, 11512, 23857, 36202, 48547, 60892, 7701, 20046, 32391, 44736, 57081, 3890, 16235, 28580, 40925, 53270, 79, 12424, 24769, 37114, 49459, 61804]
SRC2 = [32768, 32767, 0, 65535, 5, 4, 0, 65535, 57687, 15607, 39063, 62519, 20439, 43895, 1815, 25271, 48727, 6647, 30103, 53559, 11479, 34935, 58391, 16311, 39767, 63223, 21143, 44599, 2519, 25975, 49431, 7351]
OLDK = 11400714819323198485
def signed(x): return x - 65536 if x >= 32768 else x
def model(s1, s2, old, mask):
    out = 0
    for lane in range(32):
        computed = 1 if signed(s1[lane]) > signed(s2[lane]) else 0
        bit = computed if mask >> lane & 1 else old >> lane & 1
        out |= bit << lane
    return out
class MaskedReg512BothSrcAbove15DestK(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,177,117,67,101,210],2,18,275),([98,177,5,65,101,248],7,16,497),([98,145,125,71,101,207],1,31,263),([98,145,61,70,101,237],5,29,390),([98,177,93,66,101,221],3,21,322),([98,177,109,69,101,227],4,19,293),([98,177,13,68,101,246],6,22,484),([98,177,125,71,101,208],2,16,263),([98,145,5,71,101,255],7,31,503),([98,145,53,65,101,202],1,26,401),([98,145,69,67,101,244],6,28,371),([98,177,37,66,101,225],4,17,434)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpcmpgtw", ("k", a), ("x", b), 32, cc, 6))
                base = [98,177,117,67,101,210]
                bad = []
                for idx, val in [(1,49),(1,241),(1,161),(1,176),(1,178),(1,179),(1,185),(1,181),(2,245),(2,113),(2,116),(2,118),(2,119),(3,195),(3,3),(3,35),(3,99),(3,83),(3,75),(3,64),(4,99),(4,102),(5,194),(5,18),(5,82),(5,146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0,(1<<32)-1,0xAAAAAAAA,0x55555555,0x80000001,0x0000FFFF,0xFFFF0000,0x3C3C3C3C]:
                    m = machine(mod, k={2: OLDK, 3: mask}, zmm={17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98,177,117,67,101,210]))
                    self.assertEqual(m.k[2], model(SRC1, SRC2, OLDK, mask), hex(mask))
                    self.assertEqual(m.k[3], mask)
                m = machine(mod, k={7: OLDK, 1: (1<<32)-1}, zmm={31: pack(SRC1), 16: pack(SRC2)})
                m.step(dec(mod, [98,177,5,65,101,248])); self.assertEqual(m.k[7], model(SRC1, SRC2, OLDK, (1<<32)-1))
                m = machine(mod, k={1: OLDK, 7: 0xAAAAAAAA}, zmm={16: pack(SRC2), 31: pack(SRC1)})
                m.step(dec(mod, [98,145,125,71,101,207])); self.assertEqual(m.k[1], model(SRC2, SRC1, OLDK, 0xAAAAAAAA))
                # dest aliases writemask: mask and old dest read first
                m = machine(mod, k={3: 0xF0F0F0F0}, zmm={20: pack(SRC1), 21: pack(SRC2)})
                m.step(dec(mod, [98,177,93,67,101,221]))
                self.assertEqual(m.k[3], model(SRC1, SRC2, 0xF0F0F0F0, 0xF0F0F0F0))
                # destination bits above 31 are zeroed
                m = machine(mod, k={2: (1<<40) | OLDK, 3: 0}, zmm={17: pack(SRC1), 18: pack(SRC2)})
                m.step(dec(mod, [98,177,117,67,101,210])); self.assertEqual(m.k[2], OLDK & ((1<<32)-1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: OLDK, 3: (1<<32)-1}, zmm={17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98,177,117,67,101,210]))
            # signed first lanes: 32767>-32768, -32768<32767, -1<0, 0>-1,
            # 5==5, 5>4, 1>0, -2<-1 gives bits 0,3,5,6
            self.assertEqual(m.k[2] & 0xFF, 0x69)
            self.assertEqual(m.k[2], 0x59E71C69)
            m = machine(mod, k={2: OLDK, 3: 0}, zmm={17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98,177,117,67,101,210])); self.assertEqual(m.k[2], OLDK & ((1<<32)-1))
            m = machine(mod, k={2: OLDK, 3: 1<<31}, zmm={17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98,177,117,67,101,210]))
            self.assertEqual(m.k[2] & ((1<<31)-1), OLDK & ((1<<31)-1))
            self.assertEqual(m.k[2] >> 31, 1 if signed(SRC1[31]) > signed(SRC2[31]) else 0)
            # equal sources never greater, even at signed extremes
            m = machine(mod, k={2: (1<<32)-1, 3: (1<<32)-1}, zmm={17: pack(SRC1), 18: pack(SRC1)})
            m.step(dec(mod, [98,177,117,67,101,210])); self.assertEqual(m.k[2], 0)
if __name__ == "__main__": unittest.main()
