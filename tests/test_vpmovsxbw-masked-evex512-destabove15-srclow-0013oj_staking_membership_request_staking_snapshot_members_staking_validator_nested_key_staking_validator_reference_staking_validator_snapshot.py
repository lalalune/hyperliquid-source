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
def pack16(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
SRCB = [([0x80, 0xFF, 0, 0x7F, 0x81, 1, 0xFE, 0x40][i % 8] + i) & 0xFF for i in range(32)]
OLDW = [(0xA000 + i) & 0xFFFF for i in range(32)]
def model(mask, z):
    out = []
    for lane in range(32):
        if mask >> lane & 1:
            b = SRCB[lane]; out.append((b - 256) & 0xFFFF if b & 0x80 else b)
        else:
            out.append(0 if z else OLDW[lane])
    return pack16(out)
BASE = [98, 226, 125, 205, 32, 227]
class MaskedReg512DestAbove15SrcLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 226, 125, 205, 32, 227],20,('x',3),13), ([98, 226, 125, 77, 32, 227],20,('x',3),5), ([98, 226, 125, 73, 32, 192],16,('x',0),1), ([98, 66, 125, 207, 32, 255],31,('x',15),15), ([98, 66, 125, 77, 32, 201],25,('x',9),5), ([98, 66, 125, 202, 32, 192],24,('x',8),10), ([98, 226, 125, 78, 32, 201],17,('x',1),6), ([98, 66, 125, 204, 32, 246],30,('x',14),12), ([98, 226, 125, 79, 32, 255],23,('x',7),7), ([98, 66, 125, 201, 32, 228],28,('x',12),9), ([98, 194, 125, 75, 32, 210],18,('x',10),3), ([98, 98, 125, 205, 32, 218],27,('x',2),13)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmovsxbw", ("x", a), b, 64, cc, 6))
                bad = []
                for idx, val in [(1,0xF2),(1,0xA2),(1,0xE3),(1,0xE1),(1,0xE6),(2,0xFD),(2,0x7C),(2,0x7E),(2,0x6D),(2,0x75),(3,0xC8),(3,0xE8),(3,0xD8),(3,0xC0),(3,0x88),(3,0xA8),(4,0x21),(4,0x1F),(5,0x63),(5,0xA3),(5,0x03)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for z in [0, 1]:
                    for mask in [0, (1<<32)-1, 0xAAAAAAAA, 0x55555555, 0x80000001, 0x0F0F0F0F, 0xF0F0F0F0, 0x01234567]:
                        m = machine(mod, k={5: mask}, zmm={20: pack16(OLDW), 3: pack8(SRCB)})
                        m.step(dec(mod, [98, 226, 125, 205, 32, 227] if z else [98, 226, 125, 77, 32, 227]))
                        self.assertEqual(m.zmm[20], model(mask, z), (z, hex(mask)))
                        self.assertEqual(m.xmm[20], m.zmm[20] & ((1 << 128) - 1))
                        self.assertEqual(m.zmm[3], pack8(SRCB))
                m = machine(mod, k={7: (1<<32)-1}, zmm={31: pack16(OLDW), 15: pack8(SRCB)})
                m.step(dec(mod, [98, 66, 125, 207, 32, 255])); self.assertEqual(m.zmm[31], model((1<<32)-1, 1))
                m = machine(mod, k={1: 0x55555555}, zmm={16: pack16(OLDW), 0: pack8(SRCB)})
                m.step(dec(mod, [98, 226, 125, 73, 32, 192])); self.assertEqual(m.zmm[16], model(0x55555555, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={5: 0}, zmm={20: pack16(OLDW), 3: pack8(SRCB)})
            m.step(dec(mod, [98, 226, 125, 77, 32, 227])); self.assertEqual(m.zmm[20], pack16(OLDW))
            m = machine(mod, k={5: 0}, zmm={20: pack16(OLDW), 3: pack8(SRCB)})
            m.step(dec(mod, [98, 226, 125, 205, 32, 227])); self.assertEqual(m.zmm[20], 0)
            m = machine(mod, k={5: 1<<31}, zmm={20: pack16(OLDW), 3: pack8(SRCB)})
            m.step(dec(mod, [98, 226, 125, 205, 32, 227]))
            self.assertEqual(m.zmm[20], model(1<<31, 1))
            self.assertEqual(m.zmm[20] >> (16*31), (SRCB[31]-256) & 0xFFFF if SRCB[31] & 0x80 else SRCB[31])
if __name__ == "__main__": unittest.main()
