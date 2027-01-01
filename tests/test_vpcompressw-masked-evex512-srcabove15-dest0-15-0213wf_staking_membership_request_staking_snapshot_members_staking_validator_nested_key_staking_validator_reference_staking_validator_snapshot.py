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
SRC = [4096, 4369, 4642, 4915, 5188, 5461, 5734, 6007, 6280, 6553, 6826, 7099, 7372, 7645, 7918, 8191, 8464, 8737, 9010, 9283, 9556, 9829, 10102, 10375, 10648, 10921, 11194, 11467, 11740, 12013, 12286, 12559]
OLD = [32768, 33025, 33282, 33539, 33796, 34053, 34310, 34567, 34824, 35081, 35338, 35595, 35852, 36109, 36366, 36623, 36880, 37137, 37394, 37651, 37908, 38165, 38422, 38679, 38936, 39193, 39450, 39707, 39964, 40221, 40478, 40735]
def model(src, old, mask, z):
    packed = [src[lane] for lane in range(32) if mask >> lane & 1]
    out = []
    for lane in range(32):
        if lane < len(packed): out.append(packed[lane])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512SrcAbove15Dest0To15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 226, 253, 74, 99, 210], 2, 18, 2), ([98, 226, 253, 202, 99, 210], 2, 18, 10), ([98, 66, 253, 207, 99, 255], 15, 31, 15), ([98, 226, 253, 73, 99, 192], 0, 16, 1), ([98, 194, 253, 75, 99, 225], 9, 20, 3), ([98, 66, 253, 205, 99, 232], 8, 29, 13), ([98, 226, 253, 78, 99, 223], 7, 19, 6), ([98, 226, 253, 76, 99, 235], 3, 21, 4), ([98, 194, 253, 202, 99, 244], 12, 22, 10), ([98, 226, 253, 73, 99, 201], 1, 17, 1), ([98, 98, 253, 79, 99, 197], 5, 24, 7), ([98, 194, 253, 75, 99, 194], 10, 16, 3)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpcompressw", ("x", a), ("x", b), 8, cc, 6))
                base = [98, 226, 253, 74, 99, 210]
                bad = []
                for idx, val in [(1, 162), (1, 242), (1, 225), (1, 227), (1, 230), (2, 125), (2, 245), (2, 249), (2, 252), (2, 254), (2, 255), (3, 72), (3, 90), (3, 66), (3, 10), (3, 42), (3, 106), (4, 98), (4, 100), (4, 0), (4, 255), (5, 82), (5, 18), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFFFFFF, 0xAAAAAAAA, 0x55555555, 1, 1 << 31, 0x01234567, 0xF0F0F0F0, 0x0000FFFF, 0xFFFF0000, 0x80000001]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 18: pack(SRC)})
                    m.step(dec(mod, [98, 226, 253, 74, 99, 210]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 18: pack(SRC)})
                    m.step(dec(mod, [98, 226, 253, 202, 99, 210]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xAAAAAAAA}, zmm={15: pack(OLD), 31: pack(SRC)})
                m.step(dec(mod, [98, 66, 253, 207, 99, 255]))
                self.assertEqual(m.zmm[15], model(SRC, OLD, 0xAAAAAAAA, 1))
                m = machine(mod, k={1: 0x55555555}, zmm={0: pack(OLD), 16: pack(SRC)})
                m.step(dec(mod, [98, 226, 253, 73, 99, 192]))
                self.assertEqual(m.zmm[0], model(SRC, OLD, 0x55555555, 0))
                m = machine(mod, k={3: 0x0F0F0F0F}, zmm={9: pack(OLD), 20: pack(SRC)})
                m.step(dec(mod, [98, 194, 253, 75, 99, 225]))
                self.assertEqual(m.zmm[9], model(SRC, OLD, 0x0F0F0F0F, 0))
                m = machine(mod, k={5: 0xFFFFFFFF}, zmm={8: pack(OLD), 29: pack(SRC)})
                m.step(dec(mod, [98, 66, 253, 205, 99, 232]))
                self.assertEqual(m.zmm[8], pack(SRC))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 226, 253, 74, 99, 210])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 226, 253, 202, 99, 210])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xFFFFFFFF}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 226, 253, 74, 99, 210])); self.assertEqual(m.zmm[2], pack(SRC))
            m = machine(mod, k={2: 1 << 31}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 226, 253, 74, 99, 210]))
            self.assertEqual(m.zmm[2] & 0xFFFF, SRC[31])
            self.assertEqual(m.zmm[2] >> 16, pack(OLD) >> 16)
            m = machine(mod, k={2: 0b101}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 226, 253, 202, 99, 210]))
            self.assertEqual(m.zmm[2], SRC[0] | (SRC[2] << 16))
if __name__ == "__main__": unittest.main()
