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
SRC1 = [0, 1, 4294967295, 2147483648, 305419896, 2882400001, 123456789, 2147483649, 286331153, 572662306, 858993459, 1145324612, 1431655765, 1717986918, 2004318071, 3735928559]
SRC2 = [5, 4294967295, 2, 4294967295, 4275878552, 268435457, 987654321, 3, 2576980377, 2863311530, 3149642683, 3435973836, 3722304989, 4008636142, 252645135, 3405691582]
OLD = [286331153, 572662306, 858993459, 1145324612, 1431655765, 1717986918, 2004318071, 2290649224, 2576980377, 2863311530, 3149642683, 3435973836, 3722304989, 4008636142, 4294967295, 286331152]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append(s2[lane])
        elif z: out.append(0)
        else: out.append(s1[lane])
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 117, 66, 100, 210], 2, ('x', 18), 274, 6), ([98, 178, 117, 194, 100, 210], 2, ('x', 18), 282, 6), ([98, 18, 5, 199, 100, 255], 15, ('x', 31), 511, 6), ([98, 178, 125, 65, 100, 192], 0, ('x', 16), 257, 6), ([98, 50, 21, 67, 100, 204], 9, ('x', 20), 467, 6), ([98, 18, 93, 197, 100, 197], 8, ('x', 29), 333, 6), ([98, 178, 29, 70, 100, 251], 7, ('x', 19), 454, 6), ([98, 178, 13, 68, 100, 221], 3, ('x', 21), 484, 6), ([98, 50, 101, 66, 100, 230], 12, ('x', 22), 306, 6), ([98, 178, 117, 65, 100, 201], 1, ('x', 17), 273, 6), ([98, 146, 61, 65, 100, 232], 5, ('x', 24), 385, 6), ([98, 50, 5, 71, 100, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpblendmd", ("x", a), b, 8, cc, size))
                base = [98, 178, 117, 66, 100, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 242), (1, 162), (1, 186), (2, 116), (2, 118), (2, 119), (2, 245), (2, 113), (3, 64), (3, 2), (3, 34), (3, 98), (3, 82), (3, 74), (4, 99), (4, 101), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x3C3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 178, 117, 66, 100, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 178, 117, 194, 100, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 65535}, zmm={15: pack(OLD), 31: pack(SRC1)})
                m.step(dec(mod, [98, 18, 5, 199, 100, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC1, OLD, 65535, 1))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack(OLD), 16: pack(SRC1)})
                m.step(dec(mod, [98, 178, 125, 65, 100, 192]))
                self.assertEqual(m.zmm[0], model(SRC1, SRC1, OLD, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack(OLD), 29: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98, 50, 21, 67, 100, 204]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2, OLD, 0xAAAA, 0))
                m = machine(mod, k={5: 65535}, zmm={8: pack(OLD), 20: pack(SRC1), 29: pack(SRC2)})
                m.step(dec(mod, [98, 18, 93, 197, 100, 197]))
                self.assertEqual(m.zmm[8], model(SRC1, SRC2, OLD, 65535, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 65535}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 117, 66, 100, 210]))
            self.assertEqual(m.zmm[2], pack(SRC2))
            self.assertEqual(m.zmm[2] & 0xFFFFFFFF, SRC2[0])
            self.assertEqual((m.zmm[2] >> 480) & 0xFFFFFFFF, SRC2[15])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 117, 66, 100, 210])); self.assertEqual(m.zmm[2], pack(SRC1))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 117, 194, 100, 210])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 32768}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 117, 66, 100, 210]))
            self.assertEqual((m.zmm[2] >> 480) & 0xFFFFFFFF, SRC2[15])
            self.assertEqual(m.zmm[2] & ((1 << 480) - 1), pack(SRC1) & ((1 << 480) - 1))
            m = machine(mod, k={2: 0xAAAA}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 117, 194, 100, 210]))
            self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, 0xAAAA, 1))
if __name__ == "__main__": unittest.main()
