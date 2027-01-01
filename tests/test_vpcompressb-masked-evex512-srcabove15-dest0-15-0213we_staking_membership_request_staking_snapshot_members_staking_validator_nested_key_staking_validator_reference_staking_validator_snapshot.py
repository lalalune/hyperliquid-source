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
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out
SRC = [11, 48, 85, 122, 159, 196, 233, 14, 51, 88, 125, 162, 199, 236, 17, 54, 91, 128, 165, 202, 239, 20, 57, 94, 131, 168, 205, 242, 23, 60, 97, 134, 171, 208, 245, 26, 63, 100, 137, 174, 211, 248, 29, 66, 103, 140, 177, 214, 251, 32, 69, 106, 143, 180, 217, 254, 35, 72, 109, 146, 183, 220, 1, 38]
OLD = [160, 161, 162, 163, 164, 165, 166, 167, 168, 169, 170, 171, 172, 173, 174, 175, 176, 177, 178, 179, 180, 181, 182, 183, 184, 185, 186, 187, 188, 189, 190, 191, 192, 193, 194, 195, 196, 197, 198, 199, 200, 201, 202, 203, 204, 205, 206, 207, 208, 209, 210, 211, 212, 213, 214, 215, 216, 217, 218, 219, 220, 221, 222, 223]
def model(src, old, mask, z):
    selected = [src[lane] for lane in range(64) if mask >> lane & 1]
    out = []
    for lane in range(64):
        if lane < len(selected): out.append(selected[lane])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512SrcAbove15Dest0_15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 226, 125, 74, 99, 202], 2, ('x', 17), 2, 6), ([98, 226, 125, 202, 99, 202], 2, ('x', 17), 10, 6), ([98, 66, 125, 207, 99, 255], 15, ('x', 31), 15, 6), ([98, 226, 125, 73, 99, 192], 0, ('x', 16), 1, 6), ([98, 66, 125, 75, 99, 233], 9, ('x', 29), 3, 6), ([98, 194, 125, 205, 99, 224], 8, ('x', 20), 13, 6), ([98, 98, 125, 78, 99, 231], 7, ('x', 28), 6, 6), ([98, 98, 125, 76, 99, 243], 3, ('x', 30), 4, 6), ([98, 194, 125, 74, 99, 220], 12, ('x', 19), 2, 6), ([98, 226, 125, 73, 99, 201], 1, ('x', 17), 1, 6), ([98, 98, 125, 79, 99, 197], 5, ('x', 24), 7, 6), ([98, 66, 125, 75, 99, 250], 10, ('x', 31), 3, 6), ([98, 194, 125, 206, 99, 246], 14, ('x', 22), 14, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpcompressb", ("x", a), b, 1, cc, size))
                base = [98, 226, 125, 74, 99, 202]
                bad = []
                for idx, val in [(1, 162), (1, 242), (1, 225), (1, 227), (1, 234), (2, 253), (2, 117), (2, 124), (2, 126), (2, 127), (2, 121), (3, 10), (3, 42), (3, 106), (3, 90), (3, 66), (3, 72), (4, 98), (4, 100), (4, 0), (5, 138), (5, 74), (5, 10)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, (1 << 64) - 1, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, 0x8000000000000001, 0xFF, 0xFF00000000000000, 0x0123456789ABCDEF, 0xF0F0F0F0F0F0F0F0]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC)})
                    m.step(dec(mod, [98, 226, 125, 74, 99, 202]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC)})
                    m.step(dec(mod, [98, 226, 125, 202, 99, 202]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: (1 << 64) - 1}, zmm={15: pack(OLD), 31: pack(SRC)})
                m.step(dec(mod, [98, 66, 125, 207, 99, 255]))
                self.assertEqual(m.zmm[15], model(SRC, OLD, (1 << 64) - 1, 1))
                m = machine(mod, k={1: 0x5555555555555555}, zmm={0: pack(OLD), 16: pack(SRC)})
                m.step(dec(mod, [98, 226, 125, 73, 99, 192]))
                self.assertEqual(m.zmm[0], model(SRC, OLD, 0x5555555555555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAAAAAAAAAA}, zmm={9: pack(OLD), 29: pack(SRC)})
                m.step(dec(mod, [98, 66, 125, 75, 99, 233]))
                self.assertEqual(m.zmm[9], model(SRC, OLD, 0xAAAAAAAAAAAAAAAA, 0))
                m = machine(mod, k={5: 0x0F0F0F0F0F0F0F0F}, zmm={8: pack(OLD), 20: pack(SRC)})
                m.step(dec(mod, [98, 194, 125, 205, 99, 224]))
                self.assertEqual(m.zmm[8], model(SRC, OLD, 0x0F0F0F0F0F0F0F0F, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: (1 << 64) - 1}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 226, 125, 74, 99, 202])); self.assertEqual(m.zmm[2], pack(SRC))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 226, 125, 74, 99, 202])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 226, 125, 202, 99, 202])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 63}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 226, 125, 74, 99, 202]))
            self.assertEqual(m.zmm[2] & 0xFF, SRC[63])
            self.assertEqual(m.zmm[2] >> 8, pack(OLD) >> 8)
            m = machine(mod, k={2: 1 << 63}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 226, 125, 202, 99, 202]))
            self.assertEqual(m.zmm[2], SRC[63])
            m = machine(mod, k={2: 0b101}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 226, 125, 74, 99, 202]))
            self.assertEqual(m.zmm[2] & 0xFF, SRC[0])
            self.assertEqual((m.zmm[2] >> 8) & 0xFF, SRC[2])
            self.assertEqual(m.zmm[2] >> 16, pack(OLD) >> 16)
if __name__ == "__main__": unittest.main()
