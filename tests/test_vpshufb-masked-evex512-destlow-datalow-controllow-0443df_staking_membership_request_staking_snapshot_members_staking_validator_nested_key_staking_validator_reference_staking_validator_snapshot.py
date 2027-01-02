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
DATA = [(i * 7 + 3) & 0xFF for i in range(64)]
OLD = [(0xA0 + i) & 0xFF for i in range(64)]
CTRL = [((i * 29 + 5) & 0x7F) for i in range(64)]
CTRL[0], CTRL[1], CTRL[2], CTRL[3], CTRL[4], CTRL[5], CTRL[6], CTRL[7] = 0, 15, 16, 31, 0x80, 0xFF, 0x7F, 0x8F
CTRL[16], CTRL[17], CTRL[32], CTRL[48], CTRL[63] = 15, 0, 0x80, 14, 0
def model(mask, z, old=None, data=None, ctrl=None):
    old = OLD if old is None else old; data = DATA if data is None else data; ctrl = CTRL if ctrl is None else ctrl
    out = []
    for lane in range(64):
        if mask >> lane & 1:
            c = ctrl[lane]
            out.append(0 if c & 0x80 else data[(lane & ~15) | (c & 15)])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
BASE = [98, 242, 93, 203, 0, 235]
class MaskedEvex512DestLowDataLowControlLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 242, 93, 203, 0, 235],5,('x',3),75), ([98, 242, 93, 75, 0, 235],5,('x',3),67), ([98, 242, 125, 73, 0, 192],0,('x',0),1), ([98, 82, 5, 207, 0, 255],15,('x',15),255), ([98, 82, 53, 77, 0, 204],9,('x',12),149), ([98, 82, 69, 206, 0, 225],12,('x',9),126), ([98, 82, 13, 74, 0, 192],8,('x',8),226), ([98, 210, 21, 203, 0, 222],3,('x',14),219), ([98, 114, 109, 76, 0, 242],14,('x',2),36), ([98, 210, 37, 79, 0, 243],6,('x',11),183), ([98, 114, 85, 201, 0, 213],10,('x',5),89), ([98, 210, 21, 78, 0, 213],2,('x',13),214)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpshufb", ("x", a), b, 64, cc, 6))
                bad = []
                for idx, val in [(1,0xB2),(1,0xE2),(1,0xF3),(1,0xF1),(2,0xDD),(2,0x59),(2,0x5C),(2,0x5E),(3,0xEB),(3,0xAB),(3,0x8B),(3,0xDB),(3,0xC3),(3,0xC8),(4,0x77),(4,0x01),(5,0x6B),(5,0x2B),(5,0xAB)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for z in [0, 1]:
                    for mask in [0, (1 << 64) - 1, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, (1 << 63) | 1, 0xF0F0F0F0F0F0F0F0, 0x0F0F0F0F0F0F0F0F, 0xCCCCCCCCCCCCCCCC]:
                        m = machine(mod, k={5: mask}, zmm={5: pack(OLD) | (0xFF << 512), 4: pack(DATA), 3: pack(CTRL)})
                        m.step(dec(mod, [98, 242, 93, 205, 0, 235] if z else [98, 242, 93, 77, 0, 235]))
                        self.assertEqual(m.zmm[5], model(mask, z), (z, hex(mask)))
                        self.assertEqual(m.xmm[5], m.zmm[5] & ((1 << 128) - 1))
                        self.assertEqual(m.zmm[4], pack(DATA)); self.assertEqual(m.zmm[3], pack(CTRL))
                m = machine(mod, k={7: 0xF0F0F0F0F0F0F0F0}, zmm={15: pack(OLD), 14: pack(DATA)})
                m.step(dec(mod, [98, 82, 13, 207, 0, 255]))
                self.assertEqual(m.zmm[15], model(0xF0F0F0F0F0F0F0F0, 1, ctrl=OLD))
                m = machine(mod, k={1: 0x5555555555555555}, zmm={0: pack(OLD), 1: pack(DATA)})
                m.step(dec(mod, [98, 242, 117, 73, 0, 192]))
                self.assertEqual(m.zmm[0], model(0x5555555555555555, 0, data=DATA, ctrl=OLD))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={5: 0}, zmm={5: pack(OLD), 4: pack(DATA), 3: pack(CTRL)})
            m.step(dec(mod, [98, 242, 93, 77, 0, 235])); self.assertEqual(m.zmm[5], pack(OLD))
            m = machine(mod, k={5: 0}, zmm={5: pack(OLD), 4: pack(DATA), 3: pack(CTRL)})
            m.step(dec(mod, [98, 242, 93, 205, 0, 235])); self.assertEqual(m.zmm[5], 0)
            m = machine(mod, k={5: 1 << 63}, zmm={5: pack(OLD), 4: pack(DATA), 3: pack(CTRL)})
            m.step(dec(mod, [98, 242, 93, 205, 0, 235])); self.assertEqual(m.zmm[5], model(1 << 63, 1))
            m = machine(mod, k={5: (1 << 64) - 1}, zmm={5: pack(OLD), 4: pack(DATA)})
            m.step(dec(mod, [98, 242, 93, 77, 0, 237])); self.assertEqual(m.zmm[5], model((1 << 64) - 1, 0, ctrl=OLD))
if __name__ == "__main__": unittest.main()
