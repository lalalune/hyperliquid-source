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
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
SRC1 = [65536, 4294967295, 2147483647, 2147483648, 305419896, 0, 1, 4294967294, 131072, 3735928559, 1431655765, 2863311530, 65535, 4294901760, 324508639, 2147483649]
SRC2 = [65536, 4294967295, 2147483647, 2147483648, 2596069104, 2147483647, 4294967295, 2, 4294901760, 4369, 858993459, 3435973836, 65537, 65535, 610839776, 2147483647]
OLD = [4026531840, 4043374849, 4060217858, 4077060867, 4093903876, 4110746885, 4127589894, 4144432903, 4161275912, 4178118921, 4194961930, 4211804939, 4228647948, 4245490957, 4262333966, 4279176975]
def model(src1, src2, old, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1:
            def s16(v): return v - 0x10000 if v & 0x8000 else v
            out.append((s16(src1[lane] & 0xFFFF) * s16(src2[lane] & 0xFFFF) + s16(src1[lane] >> 16) * s16(src2[lane] >> 16)) & 0xFFFFFFFF)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 117, 66, 245, 210], 2, ('x', 18), 274, 6), ([98, 177, 117, 194, 245, 210], 2, ('x', 18), 282, 6), ([98, 17, 5, 199, 245, 255], 15, ('x', 31), 511, 6), ([98, 177, 125, 65, 245, 192], 0, ('x', 16), 257, 6), ([98, 49, 21, 67, 245, 204], 9, ('x', 20), 467, 6), ([98, 17, 93, 197, 245, 197], 8, ('x', 29), 333, 6), ([98, 177, 29, 70, 245, 251], 7, ('x', 19), 454, 6), ([98, 177, 13, 68, 245, 221], 3, ('x', 21), 484, 6), ([98, 49, 101, 66, 245, 230], 12, ('x', 22), 306, 6), ([98, 177, 117, 65, 245, 201], 1, ('x', 17), 273, 6), ([98, 145, 61, 65, 245, 232], 5, ('x', 24), 385, 6), ([98, 49, 5, 71, 245, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmaddwd", ("x", a), b, 64, cc, size))
                base = [98, 177, 117, 66, 245, 210]
                bad = []
                for idx, val in [(1, 176), (1, 178), (1, 179), (1, 241), (1, 161), (1, 185), (1, 181), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 2), (3, 34), (3, 98), (3, 64), (3, 82), (3, 74), (4, 244), (4, 246), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 2863311530, 1431655765, 32769, 255, 1114111, 4660]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 177, 117, 66, 245, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 177, 117, 194, 245, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFFFF}, zmm={31: pack(SRC1)})
                m.step(dec(mod, [98, 17, 5, 199, 245, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC1, OLD, 0xFFFF, 1))
                m = machine(mod, k={1: 0x55555555}, zmm={16: pack(SRC2)})
                m.step(dec(mod, [98, 177, 125, 65, 245, 192]))
                self.assertEqual(m.zmm[0], model(SRC2, SRC2, [0] * 32, 0x55555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAA}, zmm={29: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98, 49, 21, 67, 245, 204]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2, [0] * 32, 0xAAAAAAAA, 0))
                m = machine(mod, k={5: 0xFFFF}, zmm={20: pack(SRC1), 29: pack(SRC2)})
                m.step(dec(mod, [98, 17, 93, 197, 245, 197]))
                self.assertEqual(m.zmm[8], model(SRC1, SRC2, OLD, 0xFFFF, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xAAAAAAAA}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 117, 66, 245, 210]))
            self.assertEqual(m.zmm[2] & 0xFFFFFFFF, OLD[0])
            self.assertEqual((m.zmm[2] >> 32) & 0xFFFFFFFF, 2)
            self.assertEqual((m.zmm[2] >> 64) & 0xFFFFFFFF, OLD[2])
            self.assertEqual((m.zmm[2] >> 96) & 0xFFFFFFFF, 0x40000000)
            m = machine(mod, k={2: 0xFFFF}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 117, 66, 245, 210]))
            self.assertEqual(m.zmm[2] & 0xFFFFFFFF, 1)
            self.assertEqual((m.zmm[2] >> 480) & 0xFFFFFFFF, (model(SRC1, SRC2, OLD, 0xFFFF, 0) >> 480) & 0xFFFFFFFF)
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 117, 66, 245, 210]))
            self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 117, 194, 245, 210]))
            self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xFFFF}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 117, 66, 245, 210]))
            self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, 0xFFFF, 0))
if __name__ == "__main__": unittest.main()
