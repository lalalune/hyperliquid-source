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
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out
INDEX = [0, 7, 8, 15, 16, 255, 18446744073709551615, 9]
TABLE1 = [1000, 1111, 1222, 1333, 1444, 1555, 1666, 1777]
TABLE2 = [9000, 9222, 9444, 9666, 9888, 10110, 10332, 10554]
def model(index, t1, t2, mask, z):
    table = t1 + t2; out = []
    for lane in range(8):
        if mask >> lane & 1: out.append(table[index[lane] & 15])
        elif z: out.append(0)
        else: out.append(index[lane])
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 178, 245, 66, 126, 210], 2, 18, 274), ([98, 178, 245, 194, 126, 210], 2, 18, 282), ([98, 18, 133, 199, 126, 255], 15, 31, 511), ([98, 178, 253, 65, 126, 192], 0, 16, 257), ([98, 50, 149, 67, 126, 204], 9, 20, 467), ([98, 18, 221, 196, 126, 197], 8, 29, 332), ([98, 178, 157, 69, 126, 251], 7, 19, 453), ([98, 178, 141, 70, 126, 221], 3, 21, 486), ([98, 50, 229, 194, 126, 230], 12, 22, 314), ([98, 178, 245, 65, 126, 201], 1, 17, 273), ([98, 146, 189, 195, 126, 232], 5, 24, 395), ([98, 50, 133, 70, 126, 208], 10, 16, 502)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermt2q", ("x", a), ("x", b), 8, cc, 6))
                base = [98, 178, 245, 66, 126, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 242), (1, 162), (1, 186), (1, 182), (2, 117), (2, 244), (2, 246), (2, 247), (2, 241), (3, 2), (3, 34), (3, 98), (3, 64), (3, 82), (3, 74), (4, 125), (4, 127), (4, 118), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(INDEX), 17: pack(TABLE1), 18: pack(TABLE2)})
                    m.step(dec(mod, [98, 178, 245, 66, 126, 210]))
                    self.assertEqual(m.zmm[2], model(INDEX, TABLE1, TABLE2, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(INDEX, TABLE1, TABLE2, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(INDEX), 17: pack(TABLE1), 18: pack(TABLE2)})
                    m.step(dec(mod, [98, 178, 245, 194, 126, 210]))
                    self.assertEqual(m.zmm[2], model(INDEX, TABLE1, TABLE2, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFF}, zmm={15: pack(INDEX), 31: pack(TABLE1)})
                m.step(dec(mod, [98, 18, 133, 199, 126, 255]))
                self.assertEqual(m.zmm[15], model(INDEX, TABLE1, TABLE1, 0xFF, 1))
                m = machine(mod, k={1: 0x55}, zmm={0: pack(INDEX), 16: pack(TABLE2)})
                m.step(dec(mod, [98, 178, 253, 65, 126, 192]))
                self.assertEqual(m.zmm[0], model(INDEX, TABLE2, TABLE2, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack(INDEX), 29: pack(TABLE1), 20: pack(TABLE2)})
                m.step(dec(mod, [98, 50, 149, 67, 126, 204]))
                self.assertEqual(m.zmm[9], model(INDEX, TABLE1, TABLE2, 0xAA, 0))
                m = machine(mod, k={4: 0xFF}, zmm={8: pack(INDEX), 20: pack(TABLE1), 29: pack(TABLE2)})
                m.step(dec(mod, [98, 18, 221, 196, 126, 197]))
                self.assertEqual(m.zmm[8], model(INDEX, TABLE1, TABLE2, 0xFF, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFF}, zmm={2: pack(INDEX), 17: pack(TABLE1), 18: pack(TABLE2)})
            m.step(dec(mod, [98, 178, 245, 66, 126, 210]))
            self.assertEqual(m.zmm[2] & ((1 << 64) - 1), TABLE1[0])
            self.assertEqual((m.zmm[2] >> 64) & ((1 << 64) - 1), TABLE1[7])
            self.assertEqual((m.zmm[2] >> 128) & ((1 << 64) - 1), TABLE2[0])
            self.assertEqual((m.zmm[2] >> 192) & ((1 << 64) - 1), TABLE2[7])
            self.assertEqual((m.zmm[2] >> 256) & ((1 << 64) - 1), TABLE1[0])
            self.assertEqual((m.zmm[2] >> 320) & ((1 << 64) - 1), TABLE2[7])
            self.assertEqual(m.zmm[2], model(INDEX, TABLE1, TABLE2, 0xFF, 0))
            m = machine(mod, k={2: 0}, zmm={2: pack(INDEX), 17: pack(TABLE1), 18: pack(TABLE2)})
            m.step(dec(mod, [98, 178, 245, 66, 126, 210])); self.assertEqual(m.zmm[2], pack(INDEX))
            m = machine(mod, k={2: 0}, zmm={2: pack(INDEX), 17: pack(TABLE1), 18: pack(TABLE2)})
            m.step(dec(mod, [98, 178, 245, 194, 126, 210])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0x80}, zmm={2: pack(INDEX), 17: pack(TABLE1), 18: pack(TABLE2)})
            m.step(dec(mod, [98, 178, 245, 66, 126, 210]))
            self.assertEqual((m.zmm[2] >> 448) & ((1 << 64) - 1), (TABLE1 + TABLE2)[INDEX[7] & 15])
            self.assertEqual(m.zmm[2] & ((1 << 448) - 1), pack(INDEX) & ((1 << 448) - 1))
if __name__ == "__main__": unittest.main()
