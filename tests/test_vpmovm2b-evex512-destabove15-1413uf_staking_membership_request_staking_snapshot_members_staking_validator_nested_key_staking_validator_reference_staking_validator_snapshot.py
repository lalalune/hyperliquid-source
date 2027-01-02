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
def unpack_b(value):
    return [(value >> (8 * i)) & 0xFF for i in range(64)]
OLD = sum((0xA0 + (i % 32)) << (8 * i) for i in range(64))
def model(mask):
    return sum(0xFF << (8 * i) for i in range(64) if mask >> i & 1)
ALL = (1 << 64) - 1
class MaskSrc512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b in [([98,226,126,72,40,193], 16, ('k', 1)), ([98,98,126,72,40,255], 31, ('k', 7)), ([98,226,126,72,40,202], 17, ('k', 2)), ([98,226,126,72,40,227], 20, ('k', 3)), ([98,98,126,72,40,197], 24, ('k', 5)), ([98,226,126,72,40,214], 18, ('k', 6)), ([98,226,126,72,40,252], 23, ('k', 4)), ([98,98,126,72,40,247], 30, ('k', 7)), ([98,226,126,72,40,217], 19, ('k', 1)), ([98,98,126,72,40,202], 25, ('k', 2)), ([98,98,126,72,40,235], 29, ('k', 3))]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmovm2b", ("x", a), b, 4, None, 6))
                base = [98,226,126,72,40,193]
                bad = []
                for idx, val in [(1,242),(1,162),(1,194),(1,225),(1,227),(1,234),(1,230),(2,254),(2,114),(2,122),(2,125),(2,127),(2,124),(3,200),(3,8),(3,40),(3,104),(3,88),(3,64),(3,73),(3,79),(4,39),(4,41),(4,0),(5,192),(5,129),(5,65),(5,1)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, 0x8000000000000001, 0x00000000FFFFFFFF, 0xFFFFFFFF00000000, 0x3C3C3C3C3C3C3C3C, 0x01, 0x8000000000000000, 0x0123456789ABCDEF]:
                    m = machine(mod, k={1: mask}, zmm={16: OLD})
                    m.step(dec(mod, [98,226,126,72,40,193]))
                    self.assertEqual(m.zmm[16], model(mask), hex(mask))
                    self.assertEqual(m.xmm[16], model(mask) & ((1 << 128) - 1), hex(mask))
                    self.assertEqual(m.k[1], mask, hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: OLD})
                m.step(dec(mod, [98,98,126,72,40,255])); self.assertEqual(m.zmm[31], (1 << 512) - 1)
                m = machine(mod, k={2: 0x5555555555555555}, zmm={17: OLD})
                m.step(dec(mod, [98,226,126,72,40,202])); self.assertEqual(m.zmm[17], model(0x5555555555555555))
                m = machine(mod, k={5: 0x8000000000000001}, zmm={24: OLD})
                m.step(dec(mod, [98,98,126,72,40,197])); self.assertEqual(m.zmm[24], model(0x8000000000000001))
                m = machine(mod, k={3: 0}, zmm={29: OLD})
                m.step(dec(mod, [98,98,126,72,40,235])); self.assertEqual(m.zmm[29], 0)
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={1: ALL}, zmm={16: OLD})
            m.step(dec(mod, [98,226,126,72,40,193])); self.assertEqual(unpack_b(m.zmm[16]), [0xFF] * 64)
            m = machine(mod, k={1: 0}, zmm={16: OLD})
            m.step(dec(mod, [98,226,126,72,40,193])); self.assertEqual(m.zmm[16], 0)
            m = machine(mod, k={1: 0xAAAAAAAAAAAAAAAA}, zmm={16: OLD})
            m.step(dec(mod, [98,226,126,72,40,193]))
            self.assertEqual(unpack_b(m.zmm[16]), [0x00 if i % 2 == 0 else 0xFF for i in range(64)])
            m = machine(mod, k={1: 0x8000000000000001}, zmm={16: OLD})
            m.step(dec(mod, [98,226,126,72,40,193]))
            want = [0] * 64; want[0] = 0xFF; want[63] = 0xFF
            self.assertEqual(unpack_b(m.zmm[16]), want)
            m = machine(mod, k={1: 0x00000000FFFFFFFF}, zmm={16: OLD})
            m.step(dec(mod, [98,226,126,72,40,193]))
            self.assertEqual(unpack_b(m.zmm[16]), [0xFF] * 32 + [0x00] * 32)
if __name__ == "__main__": unittest.main()
