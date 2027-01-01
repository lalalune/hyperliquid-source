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
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
OLD = [4352, 4369, 4898, 4915, 5444, 5461, 5990, 6007, 6536, 6553, 7082, 7099, 7628, 7645, 8174, 8191]
TABLE = [23040, 23297, 23042, 23299, 24068, 24325, 24070, 24327, 23048, 23305, 23050, 23307, 24076, 24333, 24078, 24335]
INDEX = [4656, 65534, 4658, 65532, 4660, 65530, 4662, 65528, 4664, 65526, 4666, 65524, 4668, 65522, 4670, 65520]
def model(index, table, old, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1:
            out.append(table[index[lane] & 0xF])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg256BothAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 245, 34, 141, 210], 2, ('x', 18), 274, 6), ([98, 178, 245, 162, 141, 210], 2, ('x', 18), 282, 6), ([98, 18, 133, 167, 141, 254], 15, ('x', 30), 511, 6), ([98, 178, 253, 33, 141, 192], 0, ('x', 16), 257, 6), ([98, 50, 149, 35, 141, 205], 9, ('x', 21), 467, 6), ([98, 18, 189, 165, 141, 199], 8, ('x', 31), 397, 6), ([98, 178, 229, 38, 141, 252], 7, ('x', 20), 310, 6), ([98, 146, 205, 36, 141, 217], 3, ('x', 25), 356, 6), ([98, 50, 237, 34, 141, 225], 12, ('x', 17), 290, 6), ([98, 178, 245, 33, 141, 202], 1, ('x', 18), 273, 6), ([98, 146, 221, 33, 141, 232], 5, ('x', 24), 321, 6), ([98, 50, 133, 39, 141, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermw", ("x", a), b, 16, cc, size))
                base = [98, 178, 245, 34, 141, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 242), (1, 162), (1, 186), (1, 182), (2, 117), (2, 241), (2, 244), (2, 246), (2, 247), (3, 2), (3, 66), (3, 98), (3, 32), (3, 50), (3, 42), (4, 140), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 43690, 21845, 39321, 13107, 1114111, 26214]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xDEAD << 256), 17: pack(INDEX), 18: pack(TABLE)})
                    m.step(dec(mod, [98, 178, 245, 34, 141, 210]))
                    self.assertEqual(m.zmm[2], model(INDEX, TABLE, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(INDEX, TABLE, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(INDEX), 18: pack(TABLE)})
                    m.step(dec(mod, [98, 178, 245, 162, 141, 210]))
                    self.assertEqual(m.zmm[2], model(INDEX, TABLE, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFFFF}, zmm={15: pack(OLD), 31: pack(INDEX), 30: pack(TABLE)})
                m.step(dec(mod, [98, 18, 133, 167, 141, 254]))
                self.assertEqual(m.zmm[15], model(INDEX, TABLE, OLD, 0xFFFF, 1))
                m = machine(mod, k={1: 0xC3C3}, zmm={0: pack(OLD), 16: pack(INDEX)})
                m.step(dec(mod, [98, 178, 253, 33, 141, 192]))
                # index and table both ymm16 here
                self.assertEqual(m.zmm[0], model(INDEX, INDEX, OLD, 0xC3C3, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack(OLD), 29: pack(INDEX), 21: pack(TABLE)})
                m.step(dec(mod, [98, 50, 149, 35, 141, 205]))
                self.assertEqual(m.zmm[9], model(INDEX, TABLE, OLD, 0xAAAA, 0))
                m = machine(mod, k={5: 0xFFFF}, zmm={8: pack(OLD), 24: pack(INDEX), 31: pack(TABLE)})
                m.step(dec(mod, [98, 18, 189, 165, 141, 199]))
                self.assertEqual(m.zmm[8], model(INDEX, TABLE, OLD, 0xFFFF, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFFFF}, zmm={2: pack(OLD), 17: pack(INDEX), 18: pack(TABLE)})
            m.step(dec(mod, [98, 178, 245, 34, 141, 210]))
            self.assertEqual(m.zmm[2] & 0xFFFF, TABLE[INDEX[0] & 0xF])
            self.assertEqual((m.zmm[2] >> 16) & 0xFFFF, TABLE[INDEX[1] & 0xF])
            self.assertEqual((m.zmm[2] >> 240) & 0xFFFF, TABLE[INDEX[15] & 0xF])
            self.assertEqual(m.zmm[2] >> 256, 0)
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD) | (0xBEEF << 256), 17: pack(INDEX), 18: pack(TABLE)})
            m.step(dec(mod, [98, 178, 245, 34, 141, 210]))
            self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(INDEX), 18: pack(TABLE)})
            m.step(dec(mod, [98, 178, 245, 162, 141, 210]))
            self.assertEqual(m.zmm[2], 0)
if __name__ == "__main__": unittest.main()
