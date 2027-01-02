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
DATA = list(range(64))
OLD = [0xEE] * 64
IDENT = [i % 16 for i in range(64)]
REV = [15 - (i % 16) for i in range(64)]
MIXED = [((i * 7) % 32) | (0x80 if i % 5 == 0 else 0) for i in range(64)]
HIGH = [0x80 | (i % 16) for i in range(64)]
NIBBLE = [0x70 | (15 - (i % 16)) for i in range(64)]
def model(mask, z, idxs):
    out = []
    for i in range(64):
        if mask >> i & 1:
            out.append(0 if idxs[i] & 0x80 else DATA[(i & ~15) | (idxs[i] & 15)])
        else:
            out.append(0 if z else OLD[i])
    return packbytes(out)
BASE = [98, 226, 85, 67, 0, 228]
class MaskedReg512DestSrc1HiSrc2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 226, 85, 67, 0, 228],20,('x',4),83), ([98, 226, 85, 195, 0, 228],20,('x',4),91), ([98, 226, 125, 65, 0, 192],16,('x',0),1), ([98, 66, 5, 199, 0, 255],31,('x',15),255), ([98, 66, 117, 66, 0, 192],24,('x',8),18), ([98, 194, 13, 197, 0, 201],17,('x',9),237), ([98, 66, 101, 70, 0, 228],28,('x',12),54), ([98, 226, 53, 196, 0, 255],23,('x',7),156), ([98, 66, 125, 65, 0, 247],30,('x',15),1), ([98, 226, 77, 71, 0, 210],18,('x',2),103), ([98, 66, 29, 195, 0, 210],26,('x',10),203), ([98, 226, 109, 66, 0, 233],21,('x',1),34)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpshufb", ("x", a), b, 16, cc, 6))
                bad = []
                for idx, val in [(1,0xF2),(1,0xA2),(1,0xE3),(1,0xE1),(1,0xE0),(1,0xEA),(2,0xD5),(2,0x51),(2,0x54),(2,0x56),(2,0x57),(3,0x03),(3,0x23),(3,0x63),(3,0x53),(3,0x4B),(3,0x40),(4,0x01),(4,0x0F),(5,0x64),(5,0x24),(5,0xA4)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for idxs in [IDENT, REV, MIXED, HIGH, NIBBLE]:
                    for mask in [0, (1 << 64) - 1, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, 0x8000000000000001, 0x00000000FFFFFFFF, 0xFFFFFFFF00000000, 0x3C3C3C3C3C3C3C3C]:
                        for z in [0, 1]:
                            m = machine(mod, k={3: mask}, zmm={20: packbytes(OLD), 21: packbytes(DATA), 4: packbytes(idxs)})
                            m.step(dec(mod, [98, 226, 85, 67 + (128 if z else 0), 0, 228]))
                            self.assertEqual(m.zmm[20], model(mask, z, idxs), (idxs[:4], hex(mask), z))
                            self.assertEqual(m.xmm[20], model(mask, z, idxs) & ((1 << 128) - 1))
                m = machine(mod, k={1: (1 << 64) - 1}, zmm={16: packbytes(DATA), 0: packbytes(REV)})
                m.step(dec(mod, [98, 226, 125, 65, 0, 192]))
                self.assertEqual(m.zmm[16], packbytes([15 - (i % 16) + 16 * (i // 16) for i in range(64)]))
                m = machine(mod, k={7: (1 << 64) - 1}, zmm={31: packbytes(OLD), 15: packbytes(HIGH)})
                m.step(dec(mod, [98, 66, 5, 199, 0, 255])); self.assertEqual(m.zmm[31], 0)
                m = machine(mod, k={2: 0}, zmm={24: packbytes(OLD), 17: packbytes(DATA), 8: packbytes(IDENT)})
                m.step(dec(mod, [98, 66, 117, 66, 0, 192])); self.assertEqual(m.zmm[24], packbytes(OLD))
                m = machine(mod, k={2: 0}, zmm={24: packbytes(OLD), 17: packbytes(DATA), 8: packbytes(IDENT)})
                m.step(dec(mod, [98, 66, 117, 194, 0, 192])); self.assertEqual(m.zmm[24], 0)
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: (1 << 64) - 1}, zmm={20: packbytes(OLD), 21: packbytes(DATA), 4: packbytes(IDENT)})
            m.step(dec(mod, [98, 226, 85, 67, 0, 228])); self.assertEqual(m.zmm[20], packbytes(DATA))
            m = machine(mod, k={3: (1 << 64) - 1}, zmm={20: packbytes(OLD), 21: packbytes(DATA), 4: packbytes([0x8F] * 64)})
            m.step(dec(mod, [98, 226, 85, 67, 0, 228])); self.assertEqual(m.zmm[20], 0)
            m = machine(mod, k={3: (1 << 64) - 1}, zmm={20: packbytes(OLD), 21: packbytes(DATA), 4: packbytes([0x1F] * 64)})
            m.step(dec(mod, [98, 226, 85, 67, 0, 228]))
            self.assertEqual(m.zmm[20], packbytes([15] * 16 + [31] * 16 + [47] * 16 + [63] * 16))
            m = machine(mod, k={3: (1 << 64) - 1}, zmm={20: packbytes(OLD), 21: packbytes(DATA), 4: packbytes([0x70] * 64)})
            m.step(dec(mod, [98, 226, 85, 67, 0, 228]))
            self.assertEqual(m.zmm[20], packbytes([0] * 16 + [16] * 16 + [32] * 16 + [48] * 16))
            m = machine(mod, k={3: 0xAAAAAAAAAAAAAAAA}, zmm={20: packbytes(OLD), 21: packbytes(DATA), 4: packbytes(MIXED)})
            m.step(dec(mod, [98, 226, 85, 195, 0, 228]))
            self.assertEqual(m.zmm[20], model(0xAAAAAAAAAAAAAAAA, 1, MIXED))
if __name__ == "__main__": unittest.main()
