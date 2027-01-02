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
def pack64(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out
A = [0x0123456789ABCDEF, 0, 0xFFFFFFFFFFFFFFFF, 0xAAAAAAAAAAAAAAAA, 0x0F0F0F0F0F0F0F0F, 0x8000000000000000, 0x00000000FFFFFFFF, 0x1234567890ABCDEF]
A2 = [0x1111111111111111, 0x2222222222222222, 0, 0x3333333333333333, 0x4444444444444444, 0x5555555555555555, 0x6666666666666666, 0x7777777777777777]
B = [0xFEDCBA9876543210, 0x1111111111111111, 0, 0x5555555555555555, 0xF0F0F0F0F0F0F0F0, 1, 0xFFFFFFFF00000000, 0x0F0F0F0F0F0F0F0F]
OLD = [0xA0A0A0A0A0A0A0A0, 0xA1A1A1A1A1A1A1A1, 0xA2A2A2A2A2A2A2A2, 0xA3A3A3A3A3A3A3A3, 0xA4A4A4A4A4A4A4A4, 0xA5A5A5A5A5A5A5A5, 0xA6A6A6A6A6A6A6A6, 0xA7A7A7A7A7A7A7A7]
def model(a, b, old, mask, z):
    return pack64([(a[i] | b[i]) if mask >> i & 1 else (0 if z else old[i]) for i in range(8)])
ALL = 0xFF
class T(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,225,213,67,235,228],20,4,339),([98,225,213,195,235,228],20,4,347),([98,225,253,65,235,192],16,0,257),([98,65,133,199,235,255],31,15,511),([98,65,149,69,235,201],25,9,469),([98,193,245,194,235,214],18,14,282),([98,193,229,70,235,251],23,11,310),([98,97,141,68,235,218],27,2,484),([98,225,189,195,235,207],17,7,395),([98,65,253,65,235,240],30,8,257),([98,193,157,71,235,221],19,13,455),([98,97,205,66,235,229],28,5,354)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vporq", ("x", a), ("x", b), 8, cc, 6))
                base = [98,225,213,67,235,228]; bad = []
                for idx, val in [(1,241),(1,161),(1,226),(1,224),(1,227),(2,85),(2,212),(2,214),(2,209),(3,3),(3,35),(3,99),(3,83),(3,75),(3,64),(4,234),(4,236),(5,164),(5,36),(5,100)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    for raw, z in [([98,225,213,67,235,228], 0), ([98,225,213,195,235,228], 1)]:
                        m = machine(mod, k={3: mask}, zmm={20: pack64(OLD), 21: pack64(A), 4: pack64(B)})
                        m.step(dec(mod, raw))
                        self.assertEqual(m.zmm[20], model(A, B, OLD, mask, z), hex(mask))
                        self.assertEqual(m.xmm[20], model(A, B, OLD, mask, z) & ((1 << 128) - 1))
                m = machine(mod, k={7: ALL}, zmm={31: pack64(A2), 15: pack64(B)})
                m.step(dec(mod, [98,65,133,199,235,255])); self.assertEqual(m.zmm[31], model(A2, B, A2, ALL, 1))
                m = machine(mod, k={1: 0x55}, zmm={30: pack64(OLD), 16: pack64(A), 8: pack64(B)})
                m.step(dec(mod, [98,65,253,65,235,240])); self.assertEqual(m.zmm[30], model(A, B, OLD, 0x55, 0))
                m = machine(mod, k={5: 0xAA}, zmm={25: pack64(OLD), 29: pack64(A2), 9: pack64(B)})
                m.step(dec(mod, [98,65,149,69,235,201])); self.assertEqual(m.zmm[25], model(A2, B, OLD, 0xAA, 0))
                m = machine(mod, k={2: ALL}, zmm={18: pack64(OLD), 17: pack64(A), 14: pack64(B)})
                m.step(dec(mod, [98,193,245,194,235,214])); self.assertEqual(m.zmm[18], model(A, B, OLD, ALL, 1))
                m = machine(mod, k={3: 0x55}, zmm={21: pack64(OLD), 4: pack64(B)})
                m.step(dec(mod, [98,225,213,67,235,236])); self.assertEqual(m.zmm[21], model(OLD, B, OLD, 0x55, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: ALL}, zmm={20: pack64(OLD), 21: pack64(A), 4: pack64(B)})
            m.step(dec(mod, [98,225,213,67,235,228]))
            lanes = [(m.zmm[20] >> (64 * i)) & 0xFFFFFFFFFFFFFFFF for i in range(8)]
            self.assertEqual(lanes, [0xFFFFFFFFFFFFFFFF, 0x1111111111111111, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 0x8000000000000001, 0xFFFFFFFFFFFFFFFF, 0x1F3F5F7F9FAFCFEF])
            m = machine(mod, k={3: 0}, zmm={20: pack64(OLD), 21: pack64(A), 4: pack64(B)})
            m.step(dec(mod, [98,225,213,67,235,228])); self.assertEqual(m.zmm[20], pack64(OLD))
            m = machine(mod, k={3: 0}, zmm={20: pack64(OLD), 21: pack64(A), 4: pack64(B)})
            m.step(dec(mod, [98,225,213,195,235,228])); self.assertEqual(m.zmm[20], 0)
            m = machine(mod, k={3: 1 << 7}, zmm={20: pack64(OLD), 21: pack64(A), 4: pack64(B)})
            m.step(dec(mod, [98,225,213,67,235,228]))
            self.assertEqual((m.zmm[20] >> 448) & 0xFFFFFFFFFFFFFFFF, 0x1F3F5F7F9FAFCFEF)
            self.assertEqual(m.zmm[20] & ((1 << 448) - 1), pack64(OLD) & ((1 << 448) - 1))
if __name__ == "__main__": unittest.main()
