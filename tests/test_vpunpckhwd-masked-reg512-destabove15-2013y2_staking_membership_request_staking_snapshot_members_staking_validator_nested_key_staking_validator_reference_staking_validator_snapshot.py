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
BITS = 16; LANES = 32; LMASK = (1 << BITS) - 1
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & LMASK) << (BITS * i)
    return out
S1 = [0, 1, 65535, 32768, 32767, 32768, 32767, 65535, 65534, 344, 381, 418, 455, 492, 529, 566, 603, 640, 677, 714, 751, 788, 825, 862, 899, 936, 973, 1010, 1047, 1084, 1121, 1158]
S2 = [0, 65535, 1, 32768, 1, 32767, 32768, 0, 1, 826, 917, 1008, 1099, 1190, 1281, 1372, 1463, 1554, 1645, 1736, 1827, 1918, 2009, 2100, 2191, 2282, 2373, 2464, 2555, 2646, 2737, 2828]
OLD = [9, 8, 7, 6, 215, 268, 321, 374, 427, 480, 533, 586, 639, 692, 745, 798, 851, 904, 957, 1010, 1063, 1116, 1169, 1222, 1275, 1328, 1381, 1434, 1487, 1540, 1593, 1646]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(LANES):
        if mask >> lane & 1: out.append((s1[(lane//8)*8+4+(lane%8)//2] if lane%2==0 else s2[(lane//8)*8+4+(lane%8)//2]) & LMASK)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [([98, 225, 85, 74, 105, 204], 17, ('x', 4), 82, 6), ([98, 225, 85, 202, 105, 204], 17, ('x', 4), 90, 6), ([98, 33, 125, 199, 105, 252], 31, ('x', 20), 271, 6), ([98, 225, 125, 73, 105, 192], 16, ('x', 0), 1, 6), ([98, 129, 85, 74, 105, 207], 17, ('x', 31), 82, 6), ([98, 33, 125, 67, 105, 192], 24, ('x', 16), 259, 6), ([98, 65, 53, 205, 105, 201], 25, ('x', 9), 157, 6), ([98, 161, 117, 70, 105, 225], 20, ('x', 17), 278, 6), ([98, 161, 117, 66, 105, 201], 17, ('x', 17), 274, 6), ([98, 1, 101, 76, 105, 244], 30, ('x', 28), 52, 6)]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpunpckhwd", ("x", a), b, 64, cc, size))
                base = [98, 225, 85, 74, 105, 204]
                bad = []
                for idx, val in [(1, 241), (1, 224), (1, 226), (1, 227), (1, 234), (1, 229), (2, 213), (2, 84), (2, 86), (2, 87), (2, 81), (2, 80), (3, 10), (3, 42), (3, 106), (3, 90), (3, 72), (4, 97), (4, 254), (4, 0), (4, 255), (5, 76), (5, 12), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 4294967295, 2863311530, 1431655765, 2147483649, 267390960, 3435973836, 858993459]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 225, 85, 74, 105, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 225, 85, 202, 105, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xbbbbbbbb}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 161, 117, 66, 105, 201]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xbbbbbbbb, 0))
                m = machine(mod, k={5: 0xcccccccc}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 65, 53, 205, 105, 201]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xcccccccc, 1))
                m = machine(mod, k={7: 0xffffffff}, zmm={31: pack(OLD), 16: pack(S1), 20: pack(S1)})
                m.step(dec(mod, [98, 33, 125, 199, 105, 252]))
                self.assertEqual(m.zmm[31], model(S1, S1, OLD, 0xffffffff, 1))
if __name__ == "__main__": unittest.main()
