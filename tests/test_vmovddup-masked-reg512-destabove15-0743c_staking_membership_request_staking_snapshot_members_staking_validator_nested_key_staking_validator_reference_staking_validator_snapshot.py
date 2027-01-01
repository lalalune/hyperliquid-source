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
def pack(vals, bits):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << bits) - 1)) << (bits * i)
    return out
SRC = [286331153, 572662306, 858993459, 1145324612, 1431655765, 1717986918, 2004318071, 2290649224, 2576980377, 2863311530, 3149642683, 3435973836, 3722304989, 4008636142, 4294967295, 19088743]
OLD = [81985529216486895, 18364758544493064720, 1229801703532086340, 6148933456521300104, 11068065209510513868, 15987196962499657728, 1393753992385309920, 1089357896855742840]
def model(src_dwords, old, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1:
            d = src_dwords[2 * lane]
            out.append(d | d << 32)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out, 64)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 225, 255, 74, 18, 204], 17, ('x', 4), 2, 6), ([98, 225, 255, 202, 18, 204], 17, ('x', 4), 10, 6), ([98, 33, 255, 207, 18, 252], 31, ('x', 20), 15, 6), ([98, 225, 255, 73, 18, 192], 16, ('x', 0), 1, 6), ([98, 129, 255, 74, 18, 207], 17, ('x', 31), 2, 6), ([98, 33, 255, 76, 18, 192], 24, ('x', 16), 4, 6), ([98, 65, 255, 205, 18, 201], 25, ('x', 9), 13, 6), ([98, 161, 255, 78, 18, 225], 20, ('x', 17), 6, 6), ([98, 161, 255, 74, 18, 201], 17, ('x', 17), 2, 6), ([98, 1, 255, 76, 18, 244], 30, ('x', 28), 4, 6), ([98, 129, 255, 203, 18, 199], 16, ('x', 31), 11, 6), ([98, 1, 255, 73, 18, 255], 31, ('x', 31), 1, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vmovddup", ("x", a), b, 64, cc, size))
                base = [98, 225, 255, 74, 18, 204]
                bad = []
                for idx, val in [(1, 224), (1, 226), (1, 227), (1, 241), (1, 229), (1, 233), (2, 127), (2, 247), (2, 251), (2, 252), (2, 253), (2, 254), (3, 10), (3, 42), (3, 106), (3, 90), (3, 66), (3, 72), (4, 16), (4, 17), (4, 19), (4, 0), (5, 12), (5, 76), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF2] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0x3C, 0x1FF, 0xFFFF]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD, 64) | (0xFF << 512), 4: pack(SRC, 32)})
                    m.step(dec(mod, [98, 225, 255, 74, 18, 204]))
                    self.assertEqual(m.zmm[17], model(SRC, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(SRC, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD, 64) | (0xFF << 512), 4: pack(SRC, 32)})
                    m.step(dec(mod, [98, 225, 255, 202, 18, 204]))
                    self.assertEqual(m.zmm[17], model(SRC, OLD, mask, 1), hex(mask))
                # alias dest == src (zmm17), old dest is the source value
                m = machine(mod, k={2: 0xB0}, zmm={17: pack(SRC, 32)})
                m.step(dec(mod, [98, 161, 255, 74, 18, 201]))
                self.assertEqual(m.zmm[17], model(SRC, [pack(SRC, 32) >> (64 * i) & ((1 << 64) - 1) for i in range(8)], 0xB0, 0))
                # dest25 src9 {k5}{z}
                m = machine(mod, k={5: 0xC0}, zmm={25: pack(OLD, 64), 9: pack(SRC, 32)})
                m.step(dec(mod, [98, 65, 255, 205, 18, 201]))
                self.assertEqual(m.zmm[25], model(SRC, OLD, 0xC0, 1))
                # dest31 src20 {k7}{z}, src above 15
                m = machine(mod, k={7: 0xF0}, zmm={31: pack(OLD, 64), 20: pack(SRC, 32)})
                m.step(dec(mod, [98, 33, 255, 207, 18, 252]))
                self.assertEqual(m.zmm[31], model(SRC, OLD, 0xF0, 1))
                # dest16 src31 {k3}{z}
                m = machine(mod, k={3: 0x5A}, zmm={16: pack(OLD, 64), 31: pack(SRC, 32)})
                m.step(dec(mod, [98, 129, 255, 203, 18, 199]))
                self.assertEqual(m.zmm[16], model(SRC, OLD, 0x5A, 1))
if __name__ == "__main__": unittest.main()
