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
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out
SRC = [11529215046068469760, 11529215046068469761, 11529215046068469762, 11529215046068469763, 11529215046068469764, 11529215046068469765, 11529215046068469766, 11529215046068469767]
OLD = [13835058055282163712, 13835058055282163713, 13835058055282163714, 13835058055282163715, 13835058055282163716, 13835058055282163717, 13835058055282163718, 13835058055282163719]
def model(src, old, mask, z):
    picked = [src[i] for i in range(8) if mask >> i & 1]
    out = picked + [0 if z else old[j] for j in range(len(picked), 8)]
    return pack(out)
class MaskedReg512SrcAbove15Dest0To15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 226, 253, 74, 138, 202], 2, ('x', 17), 2, 6), ([98, 226, 253, 202, 138, 202], 2, ('x', 17), 10, 6), ([98, 66, 253, 207, 138, 255], 15, ('x', 31), 15, 6), ([98, 226, 253, 73, 138, 192], 0, ('x', 16), 1, 6), ([98, 194, 253, 75, 138, 225], 9, ('x', 20), 3, 6), ([98, 66, 253, 205, 138, 232], 8, ('x', 29), 13, 6), ([98, 226, 253, 78, 138, 223], 7, ('x', 19), 6, 6), ([98, 226, 253, 76, 138, 235], 3, ('x', 21), 4, 6), ([98, 194, 253, 74, 138, 244], 12, ('x', 22), 2, 6), ([98, 226, 253, 73, 138, 201], 1, ('x', 17), 1, 6), ([98, 98, 253, 73, 138, 197], 5, ('x', 24), 1, 6), ([98, 194, 253, 79, 138, 194], 10, ('x', 16), 7, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vcompresspd", ("x", a), b, 8, cc, size))
                base = [98, 226, 253, 74, 138, 202]
                bad = []
                for idx, val in [(1, 162), (1, 242), (1, 225), (1, 224), (1, 227), (1, 234), (1, 230), (2, 125), (2, 252), (2, 254), (2, 255), (2, 249), (2, 245), (3, 42), (3, 10), (3, 106), (3, 90), (3, 66), (3, 72), (4, 0), (4, 139), (5, 74), (5, 10), (5, 138)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C, 0x96, 1, 128]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC)})
                    m.step(dec(mod, [98, 226, 253, 74, 138, 202]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC)})
                    m.step(dec(mod, [98, 226, 253, 202, 138, 202]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 255}, zmm={15: pack(OLD), 31: pack(SRC)})
                m.step(dec(mod, [98, 66, 253, 207, 138, 255]))
                self.assertEqual(m.zmm[15], model(SRC, OLD, 255, 1))
                m = machine(mod, k={1: 0x55}, zmm={0: pack(OLD), 16: pack(SRC)})
                m.step(dec(mod, [98, 226, 253, 73, 138, 192]))
                self.assertEqual(m.zmm[0], model(SRC, OLD, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack(OLD), 20: pack(SRC)})
                m.step(dec(mod, [98, 194, 253, 75, 138, 225]))
                self.assertEqual(m.zmm[9], model(SRC, OLD, 0xAA, 0))
                m = machine(mod, k={5: 0x81}, zmm={8: pack(OLD), 29: pack(SRC)})
                m.step(dec(mod, [98, 66, 253, 205, 138, 232]))
                self.assertEqual(m.zmm[8], model(SRC, OLD, 0x81, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xAA}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 226, 253, 74, 138, 202]))
            lanes = [(m.zmm[2] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)]
            self.assertEqual(lanes, [SRC[1], SRC[3], SRC[5], SRC[7], OLD[4], OLD[5], OLD[6], OLD[7]])
            m = machine(mod, k={2: 0xAA}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 226, 253, 202, 138, 202]))
            lanes = [(m.zmm[2] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)]
            self.assertEqual(lanes, [SRC[1], SRC[3], SRC[5], SRC[7], 0, 0, 0, 0])
            m = machine(mod, k={2: 255}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 226, 253, 74, 138, 202])); self.assertEqual(m.zmm[2], pack(SRC))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 226, 253, 74, 138, 202])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 226, 253, 202, 138, 202])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 128}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 226, 253, 74, 138, 202]))
            self.assertEqual(m.zmm[2] & ((1 << 64) - 1), SRC[7])
            self.assertEqual(m.zmm[2] >> 64, pack(OLD) >> 64)
if __name__ == "__main__": unittest.main()
