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
KVALS = [0, 0xFFFFFFFF, 0xA5A5A5A5, 0x12345678, 0x80000001, 0x0000FFFF, 0xFFFF0000, 0xFFFFFFFFA5A5A5A5, 0xDEADBEEF, 1, 1 << 31]
OLD = (1 << 512) - 1
def expected(kv):
    return sum(0xFFFF << (16 * lane) for lane in range(32) if kv >> lane & 1)
class MaskSrc512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b in [([98, 226, 254, 72, 40, 202], 17, 2), ([98, 98, 254, 72, 40, 255], 31, 7), ([98, 98, 254, 72, 40, 205], 25, 5), ([98, 226, 254, 72, 40, 192], 16, 0), ([98, 98, 254, 72, 40, 193], 24, 1), ([98, 162, 254, 72, 40, 202], 17, 2), ([98, 194, 254, 72, 40, 202], 17, 2), ([98, 226, 254, 72, 40, 226], 20, 2)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmovm2w", ("x", a), ("k", b), 64, None, 6))
                base = [98, 226, 254, 72, 40, 202]
                bad = []
                for idx, val in [(1, 242), (1, 225), (1, 227), (1, 230), (2, 126), (2, 252), (2, 253), (2, 255), (2, 246), (2, 250), (3, 8), (3, 40), (3, 104), (3, 73), (3, 200), (3, 88), (3, 64), (4, 41), (4, 39), (5, 10), (5, 138)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for kv in KVALS:
                    m = machine(mod, zmm={31: OLD}, k={7: kv})
                    m.step(dec(mod, [0x62, 0x62, 0xFE, 0x48, 0x28, 0xFF]))
                    self.assertEqual(m.zmm[31], expected(kv), hex(kv))
                    self.assertEqual(m.xmm[31], expected(kv) & ((1 << 128) - 1), hex(kv))
                m = machine(mod, zmm={17: OLD}, k={2: 0xA5C3F00F})
                m.step(dec(mod, [98, 226, 254, 72, 40, 202]))
                self.assertEqual(m.zmm[17], expected(0xA5C3F00F))
                self.assertEqual(m.xmm[17], expected(0xA5C3F00F) & ((1 << 128) - 1))
                # lone top mask bit fills only word 31, rest zeroed
                m = machine(mod, zmm={17: OLD}, k={2: 1 << 31})
                m.step(dec(mod, [98, 226, 254, 72, 40, 202]))
                self.assertEqual(m.zmm[17], 0xFFFF << (16 * 31))
                # mask bits above 31 ignored
                m = machine(mod, zmm={17: OLD}, k={2: 0xFFFFFFFF00000000})
                m.step(dec(mod, [98, 226, 254, 72, 40, 202]))
                self.assertEqual(m.zmm[17], 0)
if __name__ == "__main__": unittest.main()
