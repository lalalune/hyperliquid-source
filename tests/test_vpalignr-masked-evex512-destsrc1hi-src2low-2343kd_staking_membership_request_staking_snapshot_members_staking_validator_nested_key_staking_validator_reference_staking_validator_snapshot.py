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
def packbytes(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out
SRC1 = list(range(64))
SRC2 = [100 + i for i in range(64)]
OLD = [0xEE] * 64
def model(mask, z, imm):
    out = []
    for lane in range(4):
        concat = SRC2[16*lane:16*lane+16] + SRC1[16*lane:16*lane+16]
        aligned = [(concat[i + imm] if i + imm < 32 else 0) for i in range(16)]
        for i in range(16):
            idx = 16 * lane + i
            out.append(aligned[i] if mask >> idx & 1 else (0 if z else OLD[idx]))
    return packbytes(out)
BASE = [98, 227, 85, 67, 15, 228, 5]
class MaskedReg512DestSrc1HiSrc2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 227, 85, 67, 15, 228, 5],20,('x',4),2643), ([98, 227, 85, 195, 15, 228, 5],20,('x',4),2651), ([98, 227, 125, 65, 15, 192, 0],16,('x',0),1), ([98, 67, 5, 199, 15, 255, 255],31,('x',15),130815), ([98, 67, 117, 66, 15, 192, 16],24,('x',8),8210), ([98, 195, 13, 197, 15, 201, 31],17,('x',9),16109), ([98, 67, 101, 70, 15, 228, 32],28,('x',12),16438), ([98, 227, 53, 196, 15, 255, 1],23,('x',7),668), ([98, 67, 125, 65, 15, 247, 17],30,('x',15),8705), ([98, 227, 77, 71, 15, 210, 15],18,('x',2),7783), ([98, 67, 29, 195, 15, 210, 33],26,('x',10),17099), ([98, 227, 109, 66, 15, 233, 4],21,('x',1),2082)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpalignr", ("x", a), b, 16, cc, 7))
                bad = []
                for idx, val in [(1,0xA3),(1,0xF3),(1,0xE2),(1,0xE1),(1,0xEB),(2,0xD5),(2,0x51),(2,0x54),(2,0x57),(3,0x03),(3,0x23),(3,0x63),(3,0x53),(3,0x40),(4,0x0E),(4,0x03),(4,0x00),(5,0x64),(5,0x24),(5,0xA4)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in [0, 1, 4, 15, 16, 17, 31, 32, 33, 255]:
                    for mask in [0, (1 << 64) - 1, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, 0x8000000000000001, 0x00000000FFFFFFFF, 0xFFFFFFFF00000000, 0x3C3C3C3C3C3C3C3C]:
                        for z in [0, 1]:
                            m = machine(mod, k={3: mask}, zmm={20: packbytes(OLD), 21: packbytes(SRC1), 4: packbytes(SRC2)})
                            m.step(dec(mod, [98, 227, 85, 67, 15, 228, 0][:-1] + [imm] if 0 else [98, 227, 85, 67 + (128 if z else 0), 15, 228, imm]))
                            self.assertEqual(m.zmm[20], model(mask, z, imm), (imm, hex(mask), z))
                            self.assertEqual(m.xmm[20], model(mask, z, imm) & ((1 << 128) - 1))
                m = machine(mod, k={1: (1 << 64) - 1}, zmm={16: packbytes(OLD), 0: packbytes(SRC2)})
                m.step(dec(mod, [98, 227, 125, 65, 15, 192, 4]))
                self.assertEqual(m.zmm[16], packbytes([SRC2[4 + i] if i < 12 else OLD[i - 12] for i in range(16)] + [SRC2[20 + i] if i < 12 else OLD[16 + i - 12] for i in range(16)] + [SRC2[36 + i] if i < 12 else OLD[32 + i - 12] for i in range(16)] + [SRC2[52 + i] if i < 12 else OLD[48 + i - 12] for i in range(16)]))
                m = machine(mod, k={7: (1 << 64) - 1}, zmm={31: packbytes(OLD), 15: packbytes(SRC2)})
                m.step(dec(mod, [98, 67, 5, 199, 15, 255, 32])); self.assertEqual(m.zmm[31], 0)
                m = machine(mod, k={2: 0}, zmm={24: packbytes(OLD), 17: packbytes(SRC1), 8: packbytes(SRC2)})
                m.step(dec(mod, [98, 67, 117, 66, 15, 192, 5])); self.assertEqual(m.zmm[24], packbytes(OLD))
                m = machine(mod, k={2: 0}, zmm={24: packbytes(OLD), 17: packbytes(SRC1), 8: packbytes(SRC2)})
                m.step(dec(mod, [98, 67, 117, 194, 15, 192, 5])); self.assertEqual(m.zmm[24], 0)
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: (1 << 64) - 1}, zmm={20: packbytes(OLD), 21: packbytes(SRC1), 4: packbytes(SRC2)})
            m.step(dec(mod, [98, 227, 85, 67, 15, 228, 0])); self.assertEqual(m.zmm[20], packbytes(SRC2))
            m = machine(mod, k={3: (1 << 64) - 1}, zmm={20: packbytes(OLD), 21: packbytes(SRC1), 4: packbytes(SRC2)})
            m.step(dec(mod, [98, 227, 85, 67, 15, 228, 16])); self.assertEqual(m.zmm[20], packbytes(SRC1))
            m = machine(mod, k={3: (1 << 64) - 1}, zmm={20: packbytes(OLD), 21: packbytes(SRC1), 4: packbytes(SRC2)})
            m.step(dec(mod, [98, 227, 85, 67, 15, 228, 31]))
            self.assertEqual(m.zmm[20], packbytes([15] + [0]*15 + [31] + [0]*15 + [47] + [0]*15 + [63] + [0]*15))
            m = machine(mod, k={3: 0xAAAAAAAAAAAAAAAA}, zmm={20: packbytes(OLD), 21: packbytes(SRC1), 4: packbytes(SRC2)})
            m.step(dec(mod, [98, 227, 85, 195, 15, 228, 4]))
            self.assertEqual(m.zmm[20], model(0xAAAAAAAAAAAAAAAA, 1, 4))
if __name__ == "__main__": unittest.main()
