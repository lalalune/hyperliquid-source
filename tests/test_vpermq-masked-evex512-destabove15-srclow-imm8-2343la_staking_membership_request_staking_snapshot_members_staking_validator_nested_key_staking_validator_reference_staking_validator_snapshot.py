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
SRC = [0x1000000000000000 + i for i in range(8)]
OLD = [0x2000000000000000 + i for i in range(8)]
def model(mask, z, imm):
    out = []
    for lane in range(8):
        if mask >> lane & 1:
            sel = (lane & 4) | (imm >> (2 * (lane & 3)) & 3)
            out.append(SRC[sel])
        else:
            out.append(0 if z else OLD[lane])
    return pack(out)
BASE = [98, 227, 253, 203, 0, 228, 27]
class MaskedReg512DestAbove15SrcLowImm8(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 227, 253, 75, 0, 228, 27],20,('x',4),435), ([98, 227, 253, 203, 0, 228, 27],20,('x',4),443), ([98, 227, 253, 201, 0, 192, 0],16,('x',0),9), ([98, 67, 253, 207, 0, 255, 255],31,('x',15),4095), ([98, 67, 253, 77, 0, 201, 165],25,('x',9),2645), ([98, 67, 253, 202, 0, 192, 228],24,('x',8),3658), ([98, 227, 253, 78, 0, 201, 85],17,('x',1),1366), ([98, 67, 253, 204, 0, 246, 30],30,('x',14),492), ([98, 227, 253, 79, 0, 255, 0],23,('x',7),7), ([98, 67, 253, 201, 0, 228, 177],28,('x',12),2841), ([98, 195, 253, 75, 0, 210, 78],18,('x',10),1251), ([98, 99, 253, 205, 0, 218, 216],27,('x',2),3469)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermq", ("x", a), b, 8, cc, 7))
                bad = []
                for idx, val in [(1,0xF3),(1,0xA3),(1,0xE2),(1,0xE1),(1,0xE7),(1,0xEB),(2,0x7D),(2,0xFC),(2,0xFE),(2,0xED),(2,0xF9),(3,0x8B),(3,0xEB),(3,0xDB),(3,0xC3),(3,0xC8),(4,0x01),(4,0x36),(5,0x64),(5,0xA4),(5,0x04)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in [0, 0x1B, 0xE4, 0xFF, 0x55, 0xA5, 0x1E, 0xB1]:
                    for z in [0, 1]:
                        for mask in [0, 255, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                            m = machine(mod, k={3: mask}, zmm={20: pack(OLD), 4: pack(SRC)})
                            m.step(dec(mod, [98, 227, 253, 203 if z else 75, 0, 228, imm]))
                            self.assertEqual(m.zmm[20], model(mask, z, imm), (hex(imm), z, hex(mask)))
                            self.assertEqual(m.xmm[20], m.zmm[20] & ((1 << 128) - 1))
                            self.assertEqual(m.zmm[4], pack(SRC))
                m = machine(mod, k={7: 255}, zmm={31: pack(OLD), 15: pack(SRC)})
                m.step(dec(mod, [98, 67, 253, 207, 0, 255, 255])); self.assertEqual(m.zmm[31], model(255, 1, 255))
                m = machine(mod, k={1: 0x55}, zmm={16: pack(OLD), 0: pack(SRC)})
                m.step(dec(mod, [98, 227, 253, 73, 0, 192, 0])); self.assertEqual(m.zmm[16], model(0x55, 0, 0))
                m = machine(mod, k={5: 0xAA}, zmm={25: pack(OLD), 9: pack(SRC)})
                m.step(dec(mod, [98, 67, 253, 205, 0, 201, 165])); self.assertEqual(m.zmm[25], model(0xAA, 1, 0xA5))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: 255}, zmm={20: pack(OLD), 4: pack(SRC)})
            m.step(dec(mod, [98, 227, 253, 203, 0, 228, 0x1B]))
            self.assertEqual(m.zmm[20], pack([SRC[i] for i in [3, 2, 1, 0, 7, 6, 5, 4]]))
            m = machine(mod, k={3: 255}, zmm={20: pack(OLD), 4: pack(SRC)})
            m.step(dec(mod, [98, 227, 253, 203, 0, 228, 0]))
            self.assertEqual(m.zmm[20], pack([SRC[i] for i in [0, 0, 0, 0, 4, 4, 4, 4]]))
            m = machine(mod, k={3: 255}, zmm={20: pack(OLD), 4: pack(SRC)})
            m.step(dec(mod, [98, 227, 253, 203, 0, 228, 255]))
            self.assertEqual(m.zmm[20], pack([SRC[i] for i in [3, 3, 3, 3, 7, 7, 7, 7]]))
            m = machine(mod, k={3: 0}, zmm={20: pack(OLD), 4: pack(SRC)})
            m.step(dec(mod, [98, 227, 253, 75, 0, 228, 0x1B])); self.assertEqual(m.zmm[20], pack(OLD))
            m = machine(mod, k={3: 0}, zmm={20: pack(OLD), 4: pack(SRC)})
            m.step(dec(mod, [98, 227, 253, 203, 0, 228, 0x1B])); self.assertEqual(m.zmm[20], 0)
            m = machine(mod, k={3: 128}, zmm={20: pack(OLD), 4: pack(SRC)})
            m.step(dec(mod, [98, 227, 253, 203, 0, 228, 0x1B]))
            self.assertEqual(m.zmm[20], pack([0, 0, 0, 0, 0, 0, 0, SRC[4]]))
if __name__ == "__main__": unittest.main()
