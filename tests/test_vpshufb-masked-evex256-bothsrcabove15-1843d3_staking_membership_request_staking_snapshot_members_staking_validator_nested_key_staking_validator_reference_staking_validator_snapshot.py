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
OLD = [195, 202, 209, 216, 223, 230, 237, 244, 251, 194, 201, 208, 215, 222, 229, 236, 243, 250, 193, 200, 207, 214, 221, 228, 235, 242, 249, 192, 199, 206, 213, 220]
SRC1 = [16, 19, 22, 25, 28, 31, 34, 37, 40, 43, 46, 49, 52, 55, 58, 61, 64, 67, 70, 73, 76, 79, 82, 85, 88, 91, 94, 97, 100, 103, 106, 109]
SRC2 = [0, 15, 128, 255, 1, 143, 31, 16, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 138, 12, 13, 14, 15, 0, 240, 112, 96, 80, 64, 48, 32, 17]
def model(src1, src2, old, mask, z):
    out = []
    for lane in range(32):
        if mask >> lane & 1:
            idx = src2[lane]
            out.append(0 if idx & 0x80 else src1[(lane & 16) | (idx & 0xF)])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg256BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 117, 34, 0, 210], 2, ('x', 18), 274, 6), ([98, 178, 117, 162, 0, 210], 2, ('x', 18), 282, 6), ([98, 18, 5, 167, 0, 255], 15, ('x', 31), 511, 6), ([98, 178, 125, 33, 0, 192], 0, ('x', 16), 257, 6), ([98, 50, 21, 35, 0, 204], 9, ('x', 20), 467, 6), ([98, 18, 61, 165, 0, 197], 8, ('x', 29), 397, 6), ([98, 178, 101, 38, 0, 254], 7, ('x', 22), 310, 6), ([98, 178, 85, 36, 0, 217], 3, ('x', 17), 340, 6), ([98, 18, 13, 34, 0, 225], 12, ('x', 25), 482, 6), ([98, 178, 117, 33, 0, 200], 1, ('x', 16), 273, 6), ([98, 146, 109, 33, 0, 232], 5, ('x', 24), 289, 6), ([98, 50, 5, 39, 0, 211], 10, ('x', 19), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpshufb", ("x", a), b, 1, cc, size))
                base = [98, 178, 117, 34, 0, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 162), (1, 242), (1, 186), (1, 182), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 2), (3, 66), (3, 98), (3, 32), (3, 50), (3, 42), (4, 1), (4, 54), (4, 117), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 4294967295, 2863311530, 1431655765, 2147483649, 65535, 1103806595071, 4042322160]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 256), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 178, 117, 34, 0, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 256), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 178, 117, 162, 0, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: (1 << 32) - 1}, zmm={15: pack(OLD), 31: pack(SRC1)})
                m.step(dec(mod, [98, 18, 5, 167, 0, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC1, OLD, (1 << 32) - 1, 1))
                m = machine(mod, k={1: 0xAAAAAAAA}, zmm={0: pack(OLD), 16: pack(SRC1)})
                m.step(dec(mod, [98, 178, 125, 33, 0, 192]))
                self.assertEqual(m.zmm[0], model(SRC1, SRC1, OLD, 0xAAAAAAAA, 0))
                m = machine(mod, k={3: 0xAAAAAAAA}, zmm={9: pack(OLD), 29: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98, 50, 21, 35, 0, 204]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2, OLD, 0xAAAAAAAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: (1 << 32) - 1}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 117, 34, 0, 210]))
            self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, (1 << 32) - 1, 0))
            self.assertEqual(m.zmm[2] & 0xFF, SRC1[0])
            self.assertEqual((m.zmm[2] >> 8) & 0xFF, SRC1[15])
            self.assertEqual((m.zmm[2] >> 16) & 0xFF, 0)
            self.assertEqual((m.zmm[2] >> 24) & 0xFF, 0)
            self.assertEqual((m.zmm[2] >> (8 * 16)) & 0xFF, SRC1[16 + 10])
            self.assertEqual((m.zmm[2] >> (8 * 31)) & 0xFF, SRC1[16 + 1])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 117, 34, 0, 210]))
            self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 117, 162, 0, 210]))
            self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xAAAAAAAA}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 117, 162, 0, 210]))
            self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, 0xAAAAAAAA, 1))
if __name__ == "__main__": unittest.main()
