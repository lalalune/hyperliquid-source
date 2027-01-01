import struct, sys, unittest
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
    for i, v in enumerate(vals): out |= (v & ((1 << 32) - 1)) << (32 * i)
    return out
SRC = [2684354560, 2684354561, 2684354562, 2684354563, 2684354564, 2684354565, 2684354566, 2684354567, 2684354568, 2684354569, 2684354570, 2684354571, 2684354572, 2684354573, 2684354574, 2684354575]
OLD = [3221225472, 3221225473, 3221225474, 3221225475, 3221225476, 3221225477, 3221225478, 3221225479, 3221225480, 3221225481, 3221225482, 3221225483, 3221225484, 3221225485, 3221225486, 3221225487]
def model(s, old, mask, z):
    packed = [s[i] for i in range(16) if mask >> i & 1]
    out = []
    for lane in range(16):
        if lane < len(packed): out.append(packed[lane])
        elif z: out.append(0)
        else: out.append(old[lane] & ((1 << 32) - 1))
    return pack(out)
class MaskedReg512SrcAbove15Dest0_15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 226, 125, 74, 138, 202], 2, ('x', 17), 2, 6), ([98, 226, 125, 202, 138, 210], 2, ('x', 18), 10, 6), ([98, 66, 125, 207, 138, 255], 15, ('x', 31), 15, 6), ([98, 226, 125, 73, 138, 192], 0, ('x', 16), 1, 6), ([98, 194, 125, 75, 138, 225], 9, ('x', 20), 3, 6), ([98, 66, 125, 205, 138, 232], 8, ('x', 29), 13, 6), ([98, 226, 125, 78, 138, 223], 7, ('x', 19), 6, 6), ([98, 226, 125, 76, 138, 235], 3, ('x', 21), 4, 6), ([98, 194, 125, 74, 138, 244], 12, ('x', 22), 2, 6), ([98, 226, 125, 73, 138, 201], 1, ('x', 17), 1, 6), ([98, 98, 125, 73, 138, 197], 5, ('x', 24), 1, 6), ([98, 194, 125, 79, 138, 194], 10, ('x', 16), 7, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vcompressps", ("x", a), b, 16, cc, size))
                base = [98, 226, 125, 74, 138, 202]
                bad = []
                for idx, val in [(1, 227), (1, 225), (1, 224), (1, 242), (1, 162), (1, 230), (1, 234), (2, 253), (2, 117), (2, 124), (2, 127), (2, 121), (3, 2), (3, 34), (3, 98), (3, 82), (3, 66), (3, 72), (4, 139), (4, 136), (4, 0), (4, 255), (5, 74), (5, 10), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x3C3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC)})
                    m.step(dec(mod, [98, 226, 125, 74, 138, 202]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 18: pack(SRC)})
                    m.step(dec(mod, [98, 226, 125, 202, 138, 210]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xAAAA}, zmm={15: pack(OLD), 31: pack(SRC)})
                m.step(dec(mod, [98, 66, 125, 207, 138, 255]))
                self.assertEqual(m.zmm[15], model(SRC, OLD, 0xAAAA, 1))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack(OLD), 16: pack(SRC)})
                m.step(dec(mod, [98, 226, 125, 73, 138, 192]))
                self.assertEqual(m.zmm[0], model(SRC, OLD, 0x5555, 0))
                m = machine(mod, k={3: 0xFF00}, zmm={9: pack(OLD), 20: pack(SRC)})
                m.step(dec(mod, [98, 194, 125, 75, 138, 225]))
                self.assertEqual(m.zmm[9], model(SRC, OLD, 0xFF00, 0))
                m = machine(mod, k={5: 0x00FF}, zmm={8: pack(OLD), 29: pack(SRC)})
                m.step(dec(mod, [98, 66, 125, 205, 138, 232]))
                self.assertEqual(m.zmm[8], model(SRC, OLD, 0x00FF, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xAAAA}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 226, 125, 74, 138, 202]))
            lanes = [(m.zmm[2] >> (32 * i)) & ((1 << 32) - 1) for i in range(16)]
            self.assertEqual(lanes, [0xA0000001, 0xA0000003, 0xA0000005, 0xA0000007, 0xA0000009, 0xA000000B, 0xA000000D, 0xA000000F, 0xC0000008, 0xC0000009, 0xC000000A, 0xC000000B, 0xC000000C, 0xC000000D, 0xC000000E, 0xC000000F])
            m = machine(mod, k={2: 0xAAAA}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 226, 125, 202, 138, 210]))
            lanes = [(m.zmm[2] >> (32 * i)) & ((1 << 32) - 1) for i in range(16)]
            self.assertEqual(lanes, [0xA0000001, 0xA0000003, 0xA0000005, 0xA0000007, 0xA0000009, 0xA000000B, 0xA000000D, 0xA000000F, 0, 0, 0, 0, 0, 0, 0, 0])
            m = machine(mod, k={2: 65535}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 226, 125, 74, 138, 202])); self.assertEqual(m.zmm[2], pack(SRC))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 226, 125, 74, 138, 202])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 226, 125, 202, 138, 210])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 32768}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 226, 125, 74, 138, 202]))
            self.assertEqual(m.zmm[2] & ((1 << 32) - 1), 0xA000000F)
            self.assertEqual(m.zmm[2] >> 32, pack(OLD) >> 32)
if __name__ == "__main__": unittest.main()
