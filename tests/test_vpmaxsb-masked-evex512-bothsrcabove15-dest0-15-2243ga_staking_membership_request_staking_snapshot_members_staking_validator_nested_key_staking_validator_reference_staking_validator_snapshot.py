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
SRC1 = [127, 255, 85, 122, 159, 196, 233, 14, 127, 255, 125, 162, 199, 236, 17, 54, 127, 255, 165, 202, 239, 20, 57, 94, 127, 255, 205, 242, 23, 60, 97, 134, 127, 255, 245, 26, 63, 100, 137, 174, 127, 255, 29, 66, 103, 140, 177, 214, 127, 255, 69, 106, 143, 180, 217, 254, 127, 255, 109, 146, 183, 220, 1, 38]
SRC2 = [128, 1, 113, 166, 219, 16, 69, 122, 128, 1, 25, 78, 131, 184, 237, 34, 128, 1, 193, 246, 43, 96, 149, 202, 128, 1, 105, 158, 211, 8, 61, 114, 128, 1, 17, 70, 123, 176, 229, 26, 128, 1, 185, 238, 35, 88, 141, 194, 128, 1, 97, 150, 203, 0, 53, 106, 128, 1, 9, 62, 115, 168, 221, 18]
OLD = [160, 161, 162, 163, 164, 165, 166, 167, 168, 169, 170, 171, 172, 173, 174, 175, 176, 177, 178, 179, 180, 181, 182, 183, 184, 185, 186, 187, 188, 189, 190, 191, 192, 193, 194, 195, 196, 197, 198, 199, 200, 201, 202, 203, 204, 205, 206, 207, 208, 209, 210, 211, 212, 213, 214, 215, 216, 217, 218, 219, 220, 221, 222, 223]
def model(src1, src2, old, mask, z):
    out = []
    for lane in range(64):
        if mask >> lane & 1:
            _a = src1[lane] - 256 if src1[lane] >= 128 else src1[lane]
            _b = src2[lane] - 256 if src2[lane] >= 128 else src2[lane]
            out.append(max(_a, _b) & 0xFF)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 117, 66, 60, 210], 2, ('x', 18), 274, 6), ([98, 178, 117, 194, 60, 210], 2, ('x', 18), 282, 6), ([98, 18, 5, 199, 60, 255], 15, ('x', 31), 511, 6), ([98, 178, 125, 65, 60, 192], 0, ('x', 16), 257, 6), ([98, 50, 21, 67, 60, 204], 9, ('x', 20), 467, 6), ([98, 18, 93, 197, 60, 197], 8, ('x', 29), 333, 6), ([98, 178, 29, 70, 60, 251], 7, ('x', 19), 454, 6), ([98, 178, 13, 68, 60, 221], 3, ('x', 21), 484, 6), ([98, 50, 101, 66, 60, 230], 12, ('x', 22), 306, 6), ([98, 178, 117, 65, 60, 201], 1, ('x', 17), 273, 6), ([98, 146, 61, 65, 60, 232], 5, ('x', 24), 385, 6), ([98, 50, 5, 71, 60, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmaxsb", ("x", a), b, 64, cc, size))
                base = [98, 178, 117, 66, 60, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 242), (1, 162), (1, 186), (1, 182), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 2), (3, 34), (3, 98), (3, 64), (3, 82), (3, 74), (4, 59), (4, 61), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 18446744073709551615, 12297829382473034410, 6148914691236517205, 9223372036854775809, 255, 18374966859414961920, 81985529216486895]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 178, 117, 66, 60, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 178, 117, 194, 60, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: (1<<64)-1}, zmm={31: pack(SRC1)})
                m.step(dec(mod, [98, 18, 5, 199, 60, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC1, OLD, (1<<64)-1, 1))
                m = machine(mod, k={1: 0x5555555555555555}, zmm={16: pack(SRC2)})
                m.step(dec(mod, [98, 178, 125, 65, 60, 192]))
                self.assertEqual(m.zmm[0], model(SRC2, SRC2, [0] * 64, 0x5555555555555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAAAAAAAAAA}, zmm={29: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98, 50, 21, 67, 60, 204]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2, [0] * 64, 0xAAAAAAAAAAAAAAAA, 0))
                m = machine(mod, k={5: (1<<64)-1}, zmm={20: pack(SRC1), 29: pack(SRC2)})
                m.step(dec(mod, [98, 18, 93, 197, 60, 197]))
                self.assertEqual(m.zmm[8], model(SRC1, SRC2, OLD, (1<<64)-1, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xAAAAAAAAAAAAAAAA}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 117, 66, 60, 210]))
            self.assertEqual(m.zmm[2] & 0xFF, OLD[0])
            self.assertEqual((m.zmm[2] >> 8) & 0xFF, 0x01)
            self.assertEqual((m.zmm[2] >> 16) & 0xFF, OLD[2])
            m = machine(mod, k={2: (1<<64)-1}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 117, 66, 60, 210]))
            self.assertEqual(m.zmm[2] & 0xFF, 0x7F)
            self.assertEqual((m.zmm[2] >> 8) & 0xFF, 0x01)
            self.assertEqual((m.zmm[2] >> 504) & 0xFF, max(SRC1[63]-256 if SRC1[63]>=128 else SRC1[63], SRC2[63]-256 if SRC2[63]>=128 else SRC2[63]) & 0xFF)
            self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, (1<<64)-1, 0))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 117, 66, 60, 210])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 117, 194, 60, 210])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1<<63}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 117, 66, 60, 210]))
            self.assertEqual((m.zmm[2] >> 504) & 0xFF, max(SRC1[63]-256 if SRC1[63]>=128 else SRC1[63], SRC2[63]-256 if SRC2[63]>=128 else SRC2[63]) & 0xFF)
            self.assertEqual(m.zmm[2] & ((1<<504)-1), pack(OLD) & ((1<<504)-1))
if __name__ == "__main__": unittest.main()
