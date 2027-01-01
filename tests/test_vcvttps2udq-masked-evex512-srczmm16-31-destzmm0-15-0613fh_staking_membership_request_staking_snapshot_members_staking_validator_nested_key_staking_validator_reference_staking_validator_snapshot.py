import math, struct, sys, unittest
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
def pack32(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << 32) - 1)) << (32 * i)
    return out
SRC1 = [0, 1072902963, 3220386611, 1206984704, 3204448256, 1325400064, 1333788671, 2143289344, 2139095040, 4286578688, 1333788672, 1065336439, 3212820087, 1080033280, 1266679808, 1315859240]
SRC2 = [3212836864, 3223322624, 1199570918, 1056964608, 1333788672, 1325400064, 1325400064, 1266679807, 1077931934, 1120436224, 3267887104, 1343554297, 1123516416, 0, 1258291200, 1333784576]
OLD = [3221225472, 3221225473, 3221225474, 3221225475, 3221225476, 3221225477, 3221225478, 3221225479, 3221225480, 3221225481, 3221225482, 3221225483, 3221225484, 3221225485, 3221225486, 3221225487]
def model(s1, old, mask, z):
    out = []
    for lane in range(16):
        f = struct.unpack("<f", struct.pack("<I", s1[lane]))[0]
        if not math.isfinite(f):
            computed = 1 << 31
        else:
            t = math.trunc(f)
            computed = t if 0 <= t < (1 << 32) else 1 << 31
        if mask >> lane & 1: out.append(computed)
        elif z: out.append(0)
        else: out.append(old[lane] & ((1 << 32) - 1))
    return pack32(out)
class MaskedReg512SrcAbove15DestLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 124, 74, 120, 209], 2, ('x', 17), 2, 6), ([98, 177, 124, 202, 120, 209], 2, ('x', 17), 10, 6), ([98, 17, 124, 207, 120, 255], 15, ('x', 31), 15, 6), ([98, 177, 124, 73, 120, 192], 0, ('x', 16), 1, 6), ([98, 49, 124, 75, 120, 204], 9, ('x', 20), 3, 6), ([98, 17, 124, 205, 120, 197], 8, ('x', 29), 13, 6), ([98, 177, 124, 78, 120, 251], 7, ('x', 19), 6, 6), ([98, 177, 124, 76, 120, 221], 3, ('x', 21), 4, 6), ([98, 49, 124, 74, 120, 230], 12, ('x', 22), 2, 6), ([98, 177, 124, 73, 120, 201], 1, ('x', 17), 1, 6), ([98, 145, 124, 73, 120, 232], 5, ('x', 24), 1, 6), ([98, 49, 124, 79, 120, 208], 10, ('x', 16), 7, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vcvttps2udq", ("x", a), b, 16, cc, size))
                base = [98, 177, 124, 74, 120, 209]
                bad = []
                for idx, val in [(1, 178), (1, 176), (1, 179), (1, 241), (1, 161), (1, 185), (2, 252), (2, 125), (2, 126), (2, 127), (2, 116), (2, 60), (3, 106), (3, 42), (3, 10), (3, 90), (3, 66), (3, 72), (4, 121), (4, 119), (4, 122), (4, 111), (4, 44), (4, 0), (4, 255), (5, 17), (5, 81), (5, 145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFF, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x3C3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack32(OLD), 17: pack32(SRC1), 18: pack32(SRC2)})
                    m.step(dec(mod, [98, 177, 124, 74, 120, 209]))
                    self.assertEqual(m.zmm[2], model(SRC1, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack32(OLD), 17: pack32(SRC1), 18: pack32(SRC2)})
                    m.step(dec(mod, [98, 177, 124, 202, 120, 209]))
                    self.assertEqual(m.zmm[2], model(SRC1, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFFFF}, zmm={15: pack32(OLD), 31: pack32(SRC2)})
                m.step(dec(mod, [98, 17, 124, 207, 120, 255]))
                self.assertEqual(m.zmm[15], model(SRC2, OLD, 0xFFFF, 1))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack32(OLD), 16: pack32(SRC1)})
                m.step(dec(mod, [98, 177, 124, 73, 120, 192]))
                self.assertEqual(m.zmm[0], model(SRC1, OLD, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack32(OLD), 29: pack32(SRC1), 20: pack32(SRC2)})
                m.step(dec(mod, [98, 49, 124, 75, 120, 204]))
                self.assertEqual(m.zmm[9], model(SRC2, OLD, 0xAAAA, 0))
                m = machine(mod, k={5: 0xFFFF}, zmm={8: pack32(OLD), 20: pack32(SRC1), 29: pack32(SRC2)})
                m.step(dec(mod, [98, 17, 124, 205, 120, 197]))
                self.assertEqual(m.zmm[8], model(SRC2, OLD, 0xFFFF, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFFFF}, zmm={2: pack32(OLD), 17: pack32(SRC1)})
            m.step(dec(mod, [98, 177, 124, 74, 120, 209]))
            lanes = [(m.zmm[2] >> (32 * i)) & ((1 << 32) - 1) for i in range(16)]
            self.assertEqual(lanes, [0, 1, 1 << 31, 123456, 0, 2147483648, 4294967040, 1 << 31, 1 << 31, 1 << 31, 1 << 31, 0, 0, 3, 16777216, 1000000000])
            self.assertEqual(m.zmm[2], model(SRC1, OLD, 0xFFFF, 0))
            m = machine(mod, k={2: 0xFFFF}, zmm={2: pack32(OLD), 17: pack32(SRC2)})
            m.step(dec(mod, [98, 177, 124, 74, 120, 209]))
            lanes = [(m.zmm[2] >> (32 * i)) & ((1 << 32) - 1) for i in range(16)]
            self.assertEqual(lanes, [1 << 31, 1 << 31, 65535, 0, 1 << 31, 2147483648, 2147483648, 16777215, 2, 100, 1 << 31, 1 << 31, 123, 0, 8388608, 4293918720])
            m = machine(mod, k={2: 0}, zmm={2: pack32(OLD), 17: pack32(SRC1)})
            m.step(dec(mod, [98, 177, 124, 74, 120, 209])); self.assertEqual(m.zmm[2], pack32(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack32(OLD), 17: pack32(SRC1)})
            m.step(dec(mod, [98, 177, 124, 202, 120, 209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0x8000}, zmm={2: pack32(OLD), 17: pack32(SRC1)})
            m.step(dec(mod, [98, 177, 124, 74, 120, 209]))
            self.assertEqual((m.zmm[2] >> 480) & ((1 << 32) - 1), 1000000000)
            self.assertEqual(m.zmm[2] & ((1 << 480) - 1), pack32(OLD) & ((1 << 480) - 1))
if __name__ == "__main__": unittest.main()
