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
def packq(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out
def packd(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
S1 = [9223372036854775807, 9223372036854775808, 2147483648, 2147483647, 18446744071562067968, 18446744071562067967, 0, 18446744073709551615]
S2 = [2147483648, 18446744071562067967, 12345, 18446744073709539271, 1311768467463790320, 18364758544493064720, 2147483647, 18446744071562067968]
OLD = [2684354560, 2970685713, 3257016866, 3543348019, 3829679172, 4116010325, 4402341478, 4688672631]
def sat(q):
    v = q - (1 << 64) if q >> 63 else q
    if v > 0x7FFFFFFF: return 0x7FFFFFFF
    if v < -0x80000000: return 0x80000000
    return v & 0xFFFFFFFF
def model(src, old, mask, z):
    out = []
    for i in range(8):
        if mask >> i & 1: out.append(sat(src[i]))
        elif z: out.append(0)
        else: out.append(old[i])
    return packd(out)
class MaskedRegDestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 126, 74, 37, 233], 17, ('x', 5), 2, 6), ([98, 178, 126, 202, 37, 233], 17, ('x', 5), 10, 6), ([98, 130, 126, 207, 37, 231], 31, ('x', 20), 15, 6), ([98, 178, 126, 73, 37, 192], 16, ('x', 0), 1, 6), ([98, 34, 126, 74, 37, 249], 17, ('x', 31), 2, 6), ([98, 130, 126, 75, 37, 192], 24, ('x', 16), 3, 6), ([98, 18, 126, 205, 37, 201], 25, ('x', 9), 13, 6), ([98, 162, 126, 78, 37, 204], 20, ('x', 17), 6, 6), ([98, 162, 126, 74, 37, 201], 17, ('x', 17), 2, 6), ([98, 2, 126, 76, 37, 230], 30, ('x', 28), 4, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmovsqd", ("x", a), b, 32, cc, size))
                base = [98, 178, 126, 74, 37, 233]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 242), (1, 182), (1, 186), (2, 254), (2, 124), (2, 125), (2, 127), (2, 122), (2, 6), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (3, 66), (4, 53), (4, 21), (4, 36), (4, 38), (4, 0), (4, 255), (5, 41), (5, 105), (5, 169)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 170, 85, 129, 60, 511, 65535, 5, 240]:
                    m = machine(mod, k={2: mask}, zmm={17: packd(OLD) | (0xFF << 256), 5: packq(S2)})
                    m.step(dec(mod, [98, 178, 126, 74, 37, 233]))
                    self.assertEqual(m.zmm[17], model(S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: packd(OLD) | (0xFF << 256), 5: packq(S2)})
                    m.step(dec(mod, [98, 178, 126, 202, 37, 233]))
                    self.assertEqual(m.zmm[17], model(S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xB0}, zmm={17: packq(S1)})
                m.step(dec(mod, [98, 162, 126, 74, 37, 201]))
                old_alias = [(packq(S1) >> (32 * i)) & 0xFFFFFFFF for i in range(8)]
                self.assertEqual(m.zmm[17], model(S1, old_alias, 0xB0, 0))
                m = machine(mod, k={5: 0xC0}, zmm={25: packd(OLD), 9: packq(S2)})
                m.step(dec(mod, [98, 18, 126, 205, 37, 201]))
                self.assertEqual(m.zmm[25], model(S2, OLD, 0xC0, 1))
                m = machine(mod, k={7: 0xF0}, zmm={31: packd(OLD), 20: packq(S1)})
                m.step(dec(mod, [98, 130, 126, 207, 37, 231]))
                self.assertEqual(m.zmm[31], model(S1, OLD, 0xF0, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0b101}, zmm={17: packd(OLD), 5: packq(S2)})
            m.step(dec(mod, [98, 178, 126, 74, 37, 233]))
            self.assertEqual([m.zmm[17] >> (32*i) & 0xFFFFFFFF for i in range(4)], [sat(S2[0]), OLD[1], sat(S2[2]), OLD[3]])
            m = machine(mod, k={2: 0xFF}, zmm={17: packd(OLD), 5: packq(S1)})
            m.step(dec(mod, [98, 178, 126, 74, 37, 233]))
            self.assertEqual(m.zmm[17], packd([0x7FFFFFFF, 0x80000000, 0x7FFFFFFF, 0x7FFFFFFF, 0x80000000, 0x80000000, 0, 0xFFFFFFFF]))
            m = machine(mod, k={2: 1 << 7}, zmm={17: packd(OLD) | (0xFF << 256), 5: packq(S2)})
            m.step(dec(mod, [98, 178, 126, 202, 37, 233]))
            self.assertEqual(m.zmm[17], sat(S2[7]) << (32*7))
if __name__ == "__main__": unittest.main()
