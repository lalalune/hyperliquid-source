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
def packw(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
# vpermi2w operand roles: dest initially holds IDX, EVEX.vvvv is the
# first table (FIRST), r/m is the second table (TABLE).
IDX = [((i * 13 + 5) % 64) | (0xFFC0 if i % 3 == 0 else 0) for i in range(32)]
TABLE = [0x1000 + 0x101 * i for i in range(32)]
FIRST = [0xA500 + i for i in range(32)]
def model(mask, z):
    out = []
    for lane in range(32):
        if mask >> lane & 1:
            sel = IDX[lane] & 63
            out.append((TABLE if sel & 32 else FIRST)[sel & 31])
        else:
            out.append(0 if z else IDX[lane])
    return packw(out)
BASE = [98, 162, 221, 195, 117, 235]
class MaskedReg512DestIndexHighTable1HighTable2High(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 162, 221, 195, 117, 235],21,19,331), ([98, 162, 221, 67, 117, 235],21,19,323), ([98, 162, 253, 65, 117, 192],16,16,257), ([98, 2, 133, 199, 117, 255],31,31,511), ([98, 2, 189, 69, 117, 202],25,26,389), ([98, 34, 181, 194, 117, 199],24,23,410), ([98, 162, 237, 70, 117, 206],17,22,294), ([98, 2, 149, 196, 117, 244],30,28,476), ([98, 130, 205, 71, 117, 255],23,31,359), ([98, 34, 165, 193, 117, 225],28,17,441), ([98, 2, 229, 67, 117, 209],26,25,307), ([98, 162, 141, 197, 117, 213],18,21,493)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermi2w", ("x", a), ("x", b), 32, cc, 6))
                bad = []
                for idx, val in [(1,0xE2),(1,0xB2),(1,0xA0),(1,0xA1),(1,0xA3),(1,0xAA),(1,0xA6),(2,0x5D),(2,0xD9),(2,0xDC),(2,0xDE),(2,0xDF),(3,0xCB),(3,0xC0),(3,0xD3),(3,0x83),(3,0xA3),(3,0xE3),(4,0x74),(4,0x76),(5,0x6B),(5,0xAB),(5,0x2B)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for z in [0, 1]:
                    for mask in [0, 0xFFFFFFFF, 0xAAAAAAAA, 0x55555555, 0x80000001, 0x0000FFFF, 0xFFFF0000, 0x3C3C3C3C]:
                        m = machine(mod, k={3: mask}, zmm={21: packw(IDX), 20: packw(FIRST), 19: packw(TABLE)})
                        m.step(dec(mod, [98, 162, 221, 195, 117, 235] if z else [98, 162, 221, 67, 117, 235]))
                        self.assertEqual(m.zmm[21], model(mask, z), (z, hex(mask)))
                        self.assertEqual(m.xmm[21], m.zmm[21] & ((1 << 128) - 1))
                        self.assertEqual(m.zmm[20], packw(FIRST))
                        self.assertEqual(m.zmm[19], packw(TABLE))
                m = machine(mod, k={7: 0xFFFFFFFF}, zmm={31: packw(IDX), 30: packw(FIRST), 29: packw(TABLE)})
                m.step(dec(mod, [98, 2, 141, 199, 117, 253])); self.assertEqual(m.zmm[31], model(0xFFFFFFFF, 1))
                m = machine(mod, k={1: 0x55555555}, zmm={16: packw(IDX), 17: packw(FIRST), 18: packw(TABLE)})
                m.step(dec(mod, [98, 162, 245, 65, 117, 194]))
                exp = packw([(TABLE if IDX[i] & 32 else FIRST)[IDX[i] & 31] if i % 2 == 0 else IDX[i] for i in range(32)])
                self.assertEqual(m.zmm[16], exp)
    def test_anchors(self):
        for mod in MODULES:
            # Mask 0 merging keeps old dest, i.e. the index words.
            m = machine(mod, k={3: 0}, zmm={21: packw(IDX), 20: packw(FIRST), 19: packw(TABLE)})
            m.step(dec(mod, [98, 162, 221, 67, 117, 235])); self.assertEqual(m.zmm[21], packw(IDX))
            m = machine(mod, k={3: 0}, zmm={21: packw(IDX), 20: packw(FIRST), 19: packw(TABLE)})
            m.step(dec(mod, [98, 162, 221, 195, 117, 235])); self.assertEqual(m.zmm[21], 0)
            m = machine(mod, k={3: 1<<31}, zmm={21: packw(IDX), 20: packw(FIRST), 19: packw(TABLE)})
            m.step(dec(mod, [98, 162, 221, 195, 117, 235]))
            self.assertEqual(m.zmm[21], model(1<<31, 1))
            self.assertEqual(m.zmm[21] >> (16*31), (TABLE if IDX[31] & 32 else FIRST)[IDX[31] & 31])
            # Dest/index overlaps second table (zmm19): second table
            # words are the index words, read before the dest write.
            m = machine(mod, k={3: 0xFFFFFFFF}, zmm={19: packw(IDX), 20: packw(FIRST)})
            m.step(dec(mod, [98, 162, 221, 195, 117, 219]))
            self.assertEqual(m.zmm[19], packw([(IDX if IDX[i] & 32 else FIRST)[IDX[i] & 31] for i in range(32)]))
            # Dest/index overlaps first table (zmm20): first table
            # words are the index words, read before the dest write.
            m = machine(mod, k={3: 0xFFFFFFFF}, zmm={20: packw(IDX), 19: packw(TABLE)})
            m.step(dec(mod, [98, 162, 221, 195, 117, 227]))
            self.assertEqual(m.zmm[20], packw([(TABLE if IDX[i] & 32 else IDX)[IDX[i] & 31] for i in range(32)]))
if __name__ == "__main__": unittest.main()
