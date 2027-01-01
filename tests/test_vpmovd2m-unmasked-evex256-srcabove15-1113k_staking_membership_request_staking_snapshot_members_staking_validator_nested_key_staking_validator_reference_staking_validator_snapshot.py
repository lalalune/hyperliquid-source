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
def packd(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
def model(vals):
    return sum(((v >> 31) & 1) << i for i, v in enumerate(vals))
S1 = [2147483648, 2147483647, 4294967295, 1, 0, 2147483649, 2147483646, 3735928559]
S2 = [4294967295, 4008636142, 3722304989, 3435973836, 3149642683, 2863311530, 2576980377, 2290649224]
OLDK = (1 << 64) - 1
class Unmasked256SrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b in [([98, 178, 126, 40, 57, 209], 2, 17), ([98, 178, 126, 40, 57, 192], 0, 16), ([98, 146, 126, 40, 57, 255], 7, 31), ([98, 146, 126, 40, 57, 216], 3, 24), ([98, 178, 126, 40, 57, 236], 5, 20), ([98, 146, 126, 40, 57, 201], 1, 25), ([98, 146, 126, 40, 57, 246], 6, 30), ([98, 146, 126, 40, 57, 228], 4, 28)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.size), ("vpmovd2m", ("k", a), ("x", b), 64, 6))
                base = [98, 178, 126, 40, 57, 209]
                bad = []
                for idx, val in [(1, 242), (1, 50), (1, 162), (1, 179), (1, 176), (1, 177), (1, 186), (1, 182), (2, 254), (2, 124), (2, 125), (2, 127), (2, 118), (2, 122), (3, 8), (3, 72), (3, 104), (3, 41), (3, 47), (3, 56), (3, 168), (3, 32), (4, 56), (4, 58), (4, 40), (4, 0), (5, 17), (5, 81), (5, 145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                m = machine(mod, k={2: OLDK}, zmm={17: packd(S1)})
                m.step(dec(mod, [98, 178, 126, 40, 57, 209])); self.assertEqual(m.k[2], model(S1))
                m = machine(mod, k={7: OLDK}, zmm={31: packd(S2)})
                m.step(dec(mod, [98, 146, 126, 40, 57, 255])); self.assertEqual(m.k[7], model(S2))
                m = machine(mod, k={0: OLDK}, zmm={16: 0})
                m.step(dec(mod, [98, 178, 126, 40, 57, 192])); self.assertEqual(m.k[0], 0)
                m = machine(mod, k={3: 0}, zmm={24: (1 << 256) - 1})
                m.step(dec(mod, [98, 146, 126, 40, 57, 216])); self.assertEqual(m.k[3], 0xFF)
                # only MSB counts: 0x7fffffff clear, 0x80000000 set, low bits ignored
                vals = [0x7FFFFFFF, 0x80000000, 0x00000001, 0xFFFFFFFE] * 2
                m = machine(mod, k={2: OLDK}, zmm={17: packd(vals)})
                m.step(dec(mod, [98, 178, 126, 40, 57, 209])); self.assertEqual(m.k[2], 0xAA)
                # lone lane 7 and lone lane 0 anchors, rest zeroed
                m = machine(mod, k={2: OLDK}, zmm={17: packd([0]*7 + [0x80000000])})
                m.step(dec(mod, [98, 178, 126, 40, 57, 209])); self.assertEqual(m.k[2], 1 << 7)
                m = machine(mod, k={2: OLDK}, zmm={17: packd([0xFFFFFFFF] + [0]*7)})
                m.step(dec(mod, [98, 178, 126, 40, 57, 209])); self.assertEqual(m.k[2], 1)
                # alternating patterns both phases
                for phase in (0, 1):
                    vals = [0x80000000 if (i + phase) % 2 else 0x7FFFFFFF for i in range(8)]
                    m = machine(mod, k={5: OLDK}, zmm={20: packd(vals)})
                    m.step(dec(mod, [98, 178, 126, 40, 57, 236])); self.assertEqual(m.k[5], model(vals))
if __name__ == "__main__": unittest.main()
