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
A = [([0xFFFF,0x8000,0,1,0x1234,0xFF00,0x00FF,0xAAAA][i%8] + i*257) & 0xFFFF for i in range(32)]
B = [([0xFFFF,2,0x8000,0xFFFF,0x5678,0x0101,0xFF00,0x5555][i%8] + i*131) & 0xFFFF for i in range(32)]
OLD = [(0xBEEF + i) & 0xFFFF for i in range(32)]
def model(mask, z):
    out = []
    for lane in range(32):
        if mask >> lane & 1: out.append((A[lane]*B[lane])>>16)
        else: out.append(0 if z else OLD[lane])
    return pack(out)
BASE = [98, 225, 85, 67, 228, 228]
class MaskedReg512DestSrc1HiSrc2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 225, 85, 67, 228, 228],20,('x',4),83), ([98, 225, 85, 195, 228, 228],20,('x',4),91), ([98, 225, 125, 65, 228, 192],16,('x',0),1), ([98, 65, 5, 199, 228, 255],31,('x',15),255), ([98, 65, 117, 66, 228, 192],24,('x',8),18), ([98, 193, 13, 197, 228, 201],17,('x',9),237), ([98, 65, 101, 70, 228, 228],28,('x',12),54), ([98, 225, 53, 196, 228, 255],23,('x',7),156), ([98, 65, 125, 65, 228, 247],30,('x',15),1), ([98, 225, 77, 71, 228, 210],18,('x',2),103), ([98, 65, 29, 195, 228, 210],26,('x',10),203), ([98, 225, 109, 66, 228, 233],21,('x',1),34)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmulhuw", ("x", a), b, 32, cc, 6))
                bad = []
                for idx, val in [(1,0xF1),(1,0xA1),(1,0xE2),(1,0xE0),(1,0xE3),(2,0xD5),(2,0x51),(2,0x54),(2,0x56),(2,0x57),(3,0x03),(3,0x23),(3,0x63),(3,0x53),(3,0x4B),(3,0x40),(4,0xE5),(4,0x00),(5,0x64),(5,0x24),(5,0xA4)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, (1<<32)-1, 0xAAAAAAAA, 0x55555555, 0x80000001, 0x0000FFFF, 0xFFFF0000, 0x3C3C3C3C]:
                    for z in [0,1]:
                        m = machine(mod, k={3: mask}, zmm={20: pack(OLD), 21: pack(A), 4: pack(B)})
                        m.step(dec(mod, [98, 225, 85, 195, 228, 228] if z else [98, 225, 85, 67, 228, 228]))
                        self.assertEqual(m.zmm[20], model(mask, z), (hex(mask), z))
                        self.assertEqual(m.xmm[20], model(mask, z) & ((1<<128)-1))
                m = machine(mod, k={1: (1<<32)-1}, zmm={16: pack(A), 0: pack(B)})
                m.step(dec(mod, [98, 225, 125, 65, 228, 192]))
                self.assertEqual(m.zmm[16], model((1<<32)-1, 0))
                m = machine(mod, k={7: (1<<32)-1}, zmm={31: pack(A), 15: pack(B)})
                m.step(dec(mod, [98, 65, 5, 199, 228, 255])); self.assertEqual(m.zmm[31], model((1<<32)-1, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: 0}, zmm={20: pack(OLD), 21: pack(A), 4: pack(B)})
            m.step(dec(mod, [98, 225, 85, 67, 228, 228])); self.assertEqual(m.zmm[20], pack(OLD))
            m = machine(mod, k={3: 0}, zmm={20: pack(OLD), 21: pack(A), 4: pack(B)})
            m.step(dec(mod, [98, 225, 85, 195, 228, 228])); self.assertEqual(m.zmm[20], 0)
            m = machine(mod, k={3: 1}, zmm={20: pack(OLD), 21: pack([0xFFFF]*32), 4: pack([0xFFFF]*32)})
            m.step(dec(mod, [98, 225, 85, 195, 228, 228])); self.assertEqual(m.zmm[20], 0xFFFE)
            m = machine(mod, k={3: 1}, zmm={20: pack(OLD), 21: pack([0x8000]*32), 4: pack([2]*32)})
            m.step(dec(mod, [98, 225, 85, 195, 228, 228])); self.assertEqual(m.zmm[20], 1)
if __name__ == "__main__": unittest.main()
