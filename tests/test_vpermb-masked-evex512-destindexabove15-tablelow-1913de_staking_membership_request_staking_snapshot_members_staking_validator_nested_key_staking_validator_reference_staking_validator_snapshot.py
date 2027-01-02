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
def pack8(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out
INDEX = [63, 64, 65, 127, 128, 255, 0, 1] + [(i * 37 + 11) % 256 for i in range(8, 64)]
INDEX2 = [(i * 17 + 200) % 256 for i in range(64)]
TABLE = [(i * 4 + 7) % 256 for i in range(64)]
OLD = [200 - i for i in range(64)]
def model(index, table, old, mask, z):
    return pack8([table[index[i] & 63] if mask >> i & 1 else (0 if z else old[i]) for i in range(64)])
ALL = (1 << 64) - 1
class MaskedReg512DestIndexAbove15TableLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,226,85,67,141,228],20,('x',4),339),([98,226,85,195,141,228],20,('x',4),347),([98,226,125,65,141,192],16,('x',0),257),([98,66,5,199,141,255],31,('x',15),511),([98,66,21,69,141,201],25,('x',9),469),([98,194,117,194,141,214],18,('x',14),282),([98,194,77,70,141,251],23,('x',11),358),([98,98,13,68,141,218],27,('x',2),484),([98,226,61,195,141,207],17,('x',7),395),([98,66,125,65,141,240],30,('x',8),257),([98,194,29,71,141,221],19,('x',13),455),([98,98,45,66,141,229],28,('x',5),418)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermb", ("x", a), b, 64, cc, 6))
                base = [98,226,85,67,141,228]
                bad = []
                for idx, val in [(1,242),(1,162),(1,225),(1,224),(1,227),(2,213),(2,81),(2,84),(2,86),(3,64),(3,83),(3,75),(3,35),(3,3),(3,99),(4,140),(4,142),(5,164),(5,36),(5,100)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, (1 << 63) | 1, 0xFF, 0xFF << 56, 0xFF00FF00FF00FF00, 0x0F0F0F0F0F0F0F0F]:
                    m = machine(mod, k={3: mask}, zmm={20: pack8(OLD), 21: pack8(INDEX), 4: pack8(TABLE)})
                    m.step(dec(mod, [98,226,85,67,141,228]))
                    self.assertEqual(m.zmm[20], model(INDEX, TABLE, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[20], model(INDEX, TABLE, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={3: mask}, zmm={20: pack8(OLD), 21: pack8(INDEX), 4: pack8(TABLE)})
                    m.step(dec(mod, [98,226,85,195,141,228]))
                    self.assertEqual(m.zmm[20], model(INDEX, TABLE, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: pack8(INDEX2), 15: pack8(TABLE)})
                m.step(dec(mod, [98,66,5,199,141,255])); self.assertEqual(m.zmm[31], model(INDEX2, TABLE, INDEX2, ALL, 1))
                m = machine(mod, k={1: 0x5555555555555555}, zmm={30: pack8(OLD), 16: pack8(INDEX), 8: pack8(TABLE)})
                m.step(dec(mod, [98,66,125,65,141,240])); self.assertEqual(m.zmm[30], model(INDEX, TABLE, OLD, 0x5555555555555555, 0))
                m = machine(mod, k={5: 0xAAAAAAAAAAAAAAAA}, zmm={25: pack8(OLD), 29: pack8(INDEX2), 9: pack8(TABLE)})
                m.step(dec(mod, [98,66,21,69,141,201])); self.assertEqual(m.zmm[25], model(INDEX2, TABLE, OLD, 0xAAAAAAAAAAAAAAAA, 0))
                m = machine(mod, k={2: ALL}, zmm={18: pack8(OLD), 17: pack8(INDEX), 14: pack8(TABLE)})
                m.step(dec(mod, [98,194,117,194,141,214])); self.assertEqual(m.zmm[18], model(INDEX, TABLE, OLD, ALL, 1))
                m = machine(mod, k={3: ALL}, zmm={21: pack8(INDEX), 4: pack8(TABLE)})
                m.step(dec(mod, [98,226,85,67,141,236])); self.assertEqual(m.zmm[21], model(INDEX, TABLE, INDEX, ALL, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: ALL}, zmm={20: pack8(OLD), 21: pack8(INDEX), 4: pack8(TABLE)})
            m.step(dec(mod, [98,226,85,67,141,228]))
            lanes = [(m.zmm[20] >> (8 * i)) & 0xFF for i in range(64)]
            # index 63,64,65,127,128,255,0,1 -> table 63,0,1,63,0,63,0,1 (low 6 bits)
            self.assertEqual(lanes[:8], [3, 7, 11, 3, 7, 3, 7, 11])
            self.assertEqual(lanes, [TABLE[INDEX[i] & 63] for i in range(64)])
            m = machine(mod, k={3: 0}, zmm={20: pack8(OLD), 21: pack8(INDEX), 4: pack8(TABLE)})
            m.step(dec(mod, [98,226,85,67,141,228])); self.assertEqual(m.zmm[20], pack8(OLD))
            m = machine(mod, k={3: 0}, zmm={20: pack8(OLD), 21: pack8(INDEX), 4: pack8(TABLE)})
            m.step(dec(mod, [98,226,85,195,141,228])); self.assertEqual(m.zmm[20], 0)
            m = machine(mod, k={3: 1 << 63}, zmm={20: pack8(OLD), 21: pack8(INDEX), 4: pack8(TABLE)})
            m.step(dec(mod, [98,226,85,67,141,228]))
            self.assertEqual((m.zmm[20] >> 504) & 0xFF, TABLE[INDEX[63] & 63])
            self.assertEqual(m.zmm[20] & ((1 << 504) - 1), pack8(OLD) & ((1 << 504) - 1))
if __name__ == "__main__": unittest.main()
