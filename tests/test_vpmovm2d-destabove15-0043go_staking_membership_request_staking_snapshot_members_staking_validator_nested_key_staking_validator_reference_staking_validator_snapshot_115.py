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

def machine(mod, zmm=None, k=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.k = [0] * 8; m.zmm = [0] * 32
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (zmm or {}).items(): m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    return m

KVALS = [0, 0xF, 0xA, 0x5, 0x8, 0x1, 0xFFFF, 0xDEADBEEF]
OLD = (1 << 128) - 1 | (0xFF << 300)

def expected(kv):
    return sum(0xFFFFFFFF << (32 * lane) for lane in range(4) if kv >> lane & 1)

class DestAbove15Vpmovm2d(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0x7E, 0x08, 0x38, 0xCA], 17, 2),
                    ([0x62, 0x62, 0x7E, 0x08, 0x38, 0xCB], 25, 3),
                    ([0x62, 0x62, 0x7E, 0x08, 0x38, 0xFF], 31, 7),
                    ([0x62, 0xE2, 0x7E, 0x08, 0x38, 0xC0], 16, 0),
                    ([0x62, 0x62, 0x7E, 0x08, 0x38, 0xC1], 24, 1),
                    ([0x62, 0xA2, 0x7E, 0x08, 0x38, 0xCA], 17, 2),
                    ([0x62, 0xC2, 0x7E, 0x08, 0x38, 0xCA], 17, 2),
                ]
                for raw, a, b in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.size),
                        ("vpmovm2d", ("x", a), ("k", b), 16, 6))
                base = [0x62, 0xE2, 0x7E, 0x08, 0x38, 0xCA]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE1), (1, 0xE3), (1, 0xE6),
                                 (2, 0xFE), (2, 0x7C), (2, 0x7D), (2, 0x7F), (2, 0x76), (2, 0x7A),
                                 (3, 0x28), (3, 0x48), (3, 0x09), (3, 0x88), (3, 0x18), (3, 0x00),
                                 (4, 0x39), (4, 0x28), (5, 0x0A), (5, 0x8A)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for kv in KVALS:
                    m = machine(mod, zmm={31: OLD}, k={7: kv})
                    m.step(dec(mod, [0x62, 0x62, 0x7E, 0x08, 0x38, 0xFF]))
                    self.assertEqual(m.zmm[31], expected(kv))
                    self.assertEqual(m.xmm[31], expected(kv))
                m = machine(mod, zmm={17: OLD}, k={2: 0xA5})
                m.step(dec(mod, [0x62, 0xE2, 0x7E, 0x08, 0x38, 0xCA]))
                self.assertEqual(m.zmm[17], expected(0xA5))
                self.assertEqual(m.xmm[17], expected(0xA5))
                m = machine(mod, zmm={16: OLD}, k={0: 0x9})
                m.step(dec(mod, [0x62, 0xE2, 0x7E, 0x08, 0x38, 0xC0]))
                self.assertEqual(m.xmm[16], expected(0x9))
if __name__ == "__main__":
    unittest.main()
