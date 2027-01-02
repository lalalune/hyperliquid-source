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
    data = bytes(raw).ljust(16, bytes([0x90])); return mod.decode(lambda va, n: data[va:va + n], 0)
def machine(mod, k=None, zmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}; m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (zmm or {}).items(): m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    return m
def pack32(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
A = [0x01234567, 0, 0xFFFFFFFF, 0xAAAAAAAA, 0x0F0F0F0F, 0x80000000, 0x0000FFFF, 0x12345678, 0x11111111, 0x22222222, 0, 0x33333333, 0x44444444, 0x55555555, 0x66666666, 0x77777777]
A2 = [0x11111111, 0x22222222, 0, 0x33333333, 0x44444444, 0x55555555, 0x66666666, 0x77777777, 0x88888888, 0x99999999, 0xAAAAAAAA, 0xBBBBBBBB, 0xCCCCCCCC, 0xDDDDDDDD, 0xEEEEEEEE, 0xFFFFFFFF]
B = [0xFEDCBA98, 0x11111111, 0, 0x55555555, 0xF0F0F0F0, 1, 0xFFFF0000, 0x0F0F0F0F, 0x88888888, 0x99999999, 0xAAAAAAAA, 0xBBBBBBBB, 0xCCCCCCCC, 0xDDDDDDDD, 0xEEEEEEEE, 0xFFFFFFFF]
OLD = [0xA0A0A0A0, 0xA1A1A1A1, 0xA2A2A2A2, 0xA3A3A3A3, 0xA4A4A4A4, 0xA5A5A5A5, 0xA6A6A6A6, 0xA7A7A7A7, 0xA8A8A8A8, 0xA9A9A9A9, 0xAAAAAAAA, 0xABABABAB, 0xACACACAC, 0xADADADAD, 0xAEAEAEAE, 0xAFAFAFAF]
def model(a, b, old, mask, z):
    return pack32([(a[i] | b[i]) if mask >> i & 1 else (0 if z else old[i]) for i in range(16)])
ALL = 0xFFFF
class T(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,225,85,67,235,228],20,4,339),([98,225,85,195,235,228],20,4,347),([98,225,125,65,235,192],16,0,257),([98,65,5,199,235,255],31,15,511),([98,65,21,69,235,201],25,9,469),([98,193,117,194,235,214],18,14,282),([98,193,101,70,235,251],23,11,310),([98,97,13,68,235,218],27,2,484),([98,225,61,195,235,207],17,7,395),([98,65,125,65,235,240],30,8,257),([98,193,29,71,235,221],19,13,455),([98,97,77,66,235,229],28,5,354)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpord", ("x", a), ("x", b), 16, cc, 6))
                base = [98,225,85,67,235,228]; bad = []
                for idx, val in [(1,241),(1,161),(1,226),(1,224),(1,227),(2,213),(2,84),(2,86),(2,81),(3,3),(3,35),(3,99),(3,83),(3,75),(3,64),(4,234),(4,236),(5,164),(5,36),(5,100)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x3C3C]:
                    for raw, z in [([98,225,85,67,235,228], 0), ([98,225,85,195,235,228], 1)]:
                        m = machine(mod, k={3: mask}, zmm={20: pack32(OLD), 21: pack32(A), 4: pack32(B)})
                        m.step(dec(mod, raw))
                        self.assertEqual(m.zmm[20], model(A, B, OLD, mask, z), hex(mask))
                        self.assertEqual(m.xmm[20], model(A, B, OLD, mask, z) & ((1 << 128) - 1))
                m = machine(mod, k={7: ALL}, zmm={31: pack32(A2), 15: pack32(B)})
                m.step(dec(mod, [98,65,5,199,235,255])); self.assertEqual(m.zmm[31], model(A2, B, A2, ALL, 1))
                m = machine(mod, k={1: 0x5555}, zmm={30: pack32(OLD), 16: pack32(A), 8: pack32(B)})
                m.step(dec(mod, [98,65,125,65,235,240])); self.assertEqual(m.zmm[30], model(A, B, OLD, 0x5555, 0))
                m = machine(mod, k={5: 0xAAAA}, zmm={25: pack32(OLD), 29: pack32(A2), 9: pack32(B)})
                m.step(dec(mod, [98,65,21,69,235,201])); self.assertEqual(m.zmm[25], model(A2, B, OLD, 0xAAAA, 0))
                m = machine(mod, k={2: ALL}, zmm={18: pack32(OLD), 17: pack32(A), 14: pack32(B)})
                m.step(dec(mod, [98,193,117,194,235,214])); self.assertEqual(m.zmm[18], model(A, B, OLD, ALL, 1))
                m = machine(mod, k={3: 0x5555}, zmm={21: pack32(OLD), 4: pack32(B)})
                m.step(dec(mod, [98,225,85,67,235,236])); self.assertEqual(m.zmm[21], model(OLD, B, OLD, 0x5555, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: ALL}, zmm={20: pack32(OLD), 21: pack32(A), 4: pack32(B)})
            m.step(dec(mod, [98,225,85,67,235,228]))
            lanes = [(m.zmm[20] >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
            self.assertEqual(lanes, [0xFFFFFFFF, 0x11111111, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0x80000001, 0xFFFFFFFF, 0x1F3F5F7F, 0x99999999, 0xBBBBBBBB, 0xAAAAAAAA, 0xBBBBBBBB, 0xCCCCCCCC, 0xDDDDDDDD, 0xEEEEEEEE, 0xFFFFFFFF])
            m = machine(mod, k={3: 0}, zmm={20: pack32(OLD), 21: pack32(A), 4: pack32(B)})
            m.step(dec(mod, [98,225,85,67,235,228])); self.assertEqual(m.zmm[20], pack32(OLD))
            m = machine(mod, k={3: 0}, zmm={20: pack32(OLD), 21: pack32(A), 4: pack32(B)})
            m.step(dec(mod, [98,225,85,195,235,228])); self.assertEqual(m.zmm[20], 0)
            m = machine(mod, k={3: 1 << 15}, zmm={20: pack32(OLD), 21: pack32(A), 4: pack32(B)})
            m.step(dec(mod, [98,225,85,67,235,228]))
            self.assertEqual((m.zmm[20] >> 480) & 0xFFFFFFFF, 0xFFFFFFFF)
            self.assertEqual(m.zmm[20] & ((1 << 480) - 1), pack32(OLD) & ((1 << 480) - 1))
if __name__ == "__main__": unittest.main()
