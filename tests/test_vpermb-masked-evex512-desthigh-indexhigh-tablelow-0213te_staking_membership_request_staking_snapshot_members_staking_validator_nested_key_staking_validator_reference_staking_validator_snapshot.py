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
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out
IDX = [(i * 37 + 11) & 0xFF for i in range(64)]
IDX[0], IDX[1], IDX[2], IDX[3], IDX[4] = 0, 63, 64, 127, 255
TAB = [(i * 3 + 7) & 0xFF for i in range(64)]
OLD = [(255 - i) & 0xFF for i in range(64)]
def model(mask, z, idx=None, tab=None, old=None):
    idx = IDX if idx is None else idx; tab = TAB if tab is None else tab; old = OLD if old is None else old
    out = []
    for lane in range(64):
        if mask >> lane & 1: out.append(tab[idx[lane] & 63])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
BASE = [98, 226, 93, 195, 141, 235]
class MaskedEvex512DestHighIndexHighTableLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 226, 93, 195, 141, 235],21,('x',3),331), ([98, 226, 93, 67, 141, 235],21,('x',3),323), ([98, 226, 125, 65, 141, 192],16,('x',0),257), ([98, 66, 5, 199, 141, 255],31,('x',15),511), ([98, 66, 53, 69, 141, 204],25,('x',12),405), ([98, 66, 117, 198, 141, 225],28,('x',9),286), ([98, 66, 61, 66, 141, 192],24,('x',8),386), ([98, 194, 21, 195, 141, 222],19,('x',14),475), ([98, 98, 109, 68, 141, 242],30,('x',2),292), ([98, 194, 13, 71, 141, 243],22,('x',11),487), ([98, 98, 85, 193, 141, 213],26,('x',5),345), ([98, 194, 37, 70, 141, 213],18,('x',13),438)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermb", ("x", a), b, 64, cc, 6))
                bad = []
                for idx, val in [(1,0xA2),(1,0xF2),(1,0xE3),(1,0xE1),(2,0xDD),(2,0x59),(2,0x5E),(2,0x5F),(3,0xCB),(3,0xC0),(3,0xD3),(3,0x83),(3,0xA3),(3,0xE3),(4,0x8C),(4,0x8E),(5,0x6B),(5,0x0B),(5,0x8B)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for z in [0, 1]:
                    for mask in [0, (1 << 64) - 1, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, 0x8000000000000001, 0xF0F0F0F0F0F0F0F0, 0x0F0F0F0F0F0F0F0F, 0xCCCCCCCCCCCCCCCC]:
                        m = machine(mod, k={5: mask}, zmm={21: pack(OLD) | (0xFF << 512), 20: pack(IDX), 3: pack(TAB)})
                        m.step(dec(mod, [98, 226, 93, 197, 141, 235] if z else [98, 226, 93, 69, 141, 235]))
                        self.assertEqual(m.zmm[21], model(mask, z), (z, hex(mask)))
                        self.assertEqual(m.xmm[21], m.zmm[21] & ((1 << 128) - 1))
                        self.assertEqual(m.zmm[20], pack(IDX)); self.assertEqual(m.zmm[3], pack(TAB))
                m = machine(mod, k={7: 0xF0F0F0F0F0F0F0F0}, zmm={31: pack(IDX), 15: pack(TAB)})
                m.step(dec(mod, [98, 66, 5, 199, 141, 255]))
                self.assertEqual(m.zmm[31], model(0xF0F0F0F0F0F0F0F0, 1, idx=IDX, tab=TAB, old=IDX))
                m = machine(mod, k={1: 0x5555555555555555}, zmm={16: pack(OLD), 0: pack(IDX)})
                m.step(dec(mod, [98, 226, 125, 65, 141, 192]))
                self.assertEqual(m.zmm[16], model(0x5555555555555555, 0, idx=OLD, tab=IDX, old=OLD))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={5: 0}, zmm={21: pack(OLD), 20: pack(IDX), 3: pack(TAB)})
            m.step(dec(mod, [98, 226, 93, 69, 141, 235])); self.assertEqual(m.zmm[21], pack(OLD))
            m = machine(mod, k={5: 0}, zmm={21: pack(OLD), 20: pack(IDX), 3: pack(TAB)})
            m.step(dec(mod, [98, 226, 93, 197, 141, 235])); self.assertEqual(m.zmm[21], 0)
            m = machine(mod, k={5: 1 << 63}, zmm={21: pack(OLD), 20: pack(IDX), 3: pack(TAB)})
            m.step(dec(mod, [98, 226, 93, 197, 141, 235])); self.assertEqual(m.zmm[21], model(1 << 63, 1))
if __name__ == "__main__": unittest.main()
