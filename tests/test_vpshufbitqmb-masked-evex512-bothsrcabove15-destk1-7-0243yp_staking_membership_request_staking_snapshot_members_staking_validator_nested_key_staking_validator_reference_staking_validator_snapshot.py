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
SRC1 = [170, 85, 255, 0, 129, 60, 195, 150, 170, 85, 255, 0, 129, 60, 195, 150, 170, 85, 255, 0, 129, 60, 195, 150, 170, 85, 255, 0, 129, 60, 195, 150, 170, 85, 255, 0, 129, 60, 195, 150, 170, 85, 255, 0, 129, 60, 195, 150, 170, 85, 255, 0, 129, 60, 195, 150, 170, 85, 255, 0, 129, 60, 195, 150]
SRC2 = [248, 249, 250, 251, 252, 253, 254, 255, 248, 249, 250, 251, 252, 253, 254, 255, 248, 249, 250, 251, 252, 253, 254, 255, 248, 249, 250, 251, 252, 253, 254, 255, 248, 249, 250, 251, 252, 253, 254, 255, 248, 249, 250, 251, 252, 253, 254, 255, 248, 249, 250, 251, 252, 253, 254, 255, 248, 249, 250, 251, 252, 253, 254, 255]
def model(s1, s2, writemask):
    out = 0
    for lane in range(64):
        bit = (s1[lane] >> (s2[lane] & 7)) & 1
        if bit and (writemask >> lane) & 1: out |= 1 << lane
    return out
class MaskedReg512BothSrcAbove15DestK(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 117, 67, 143, 210], 2, ('x', 18), 275, 6), ([98, 178, 125, 71, 143, 200], 1, ('x', 16), 263, 6), ([98, 146, 5, 65, 143, 255], 7, ('x', 31), 497, 6), ([98, 178, 21, 69, 143, 220], 3, ('x', 20), 469, 6), ([98, 146, 93, 66, 143, 237], 5, ('x', 29), 322, 6), ([98, 178, 29, 70, 143, 227], 4, ('x', 19), 454, 6), ([98, 178, 101, 68, 143, 246], 6, ('x', 22), 308, 6), ([98, 146, 61, 65, 143, 208], 2, ('x', 24), 385, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpshufbitqmb", ("k", a), b, 64, cc, size))
                base = [98, 178, 117, 67, 143, 210]
                bad = []
                for idx, val in [(1, 50), (1, 242), (1, 162), (1, 177), (1, 179), (1, 186), (2, 246), (2, 114), (2, 118), (2, 119), (2, 116), (3, 195), (3, 35), (3, 3), (3, 99), (3, 83), (3, 75), (3, 64), (4, 142), (4, 144), (4, 0), (5, 146), (5, 18), (5, 194)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, (1 << 64) - 1, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, 0x8000000000000001, 0x00000000FFFFFFFF, 0xFFFFFFFF00000000, 0x3C3C3C3C3C3C3C3C]:
                    m = machine(mod, k={2: (1 << 64) - 1, 3: mask}, zmm={17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 178, 117, 67, 143, 210]))
                    self.assertEqual(m.k[2], model(SRC1, SRC2, mask), hex(mask))
                    self.assertEqual(m.k[3], mask)
                m = machine(mod, k={7: (1 << 64) - 1}, zmm={16: pack(SRC1)})
                m.step(dec(mod, [98, 178, 125, 71, 143, 200]))
                self.assertEqual(m.k[1], model(SRC1, SRC1, (1 << 64) - 1))
                m = machine(mod, k={1: 0xAAAAAAAAAAAAAAAA}, zmm={31: pack(SRC2)})
                m.step(dec(mod, [98, 146, 5, 65, 143, 255]))
                self.assertEqual(m.k[7], model(SRC2, SRC2, 0xAAAAAAAAAAAAAAAA))
                m = machine(mod, k={5: 0x5555555555555555}, zmm={29: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98, 178, 21, 69, 143, 220]))
                self.assertEqual(m.k[3], model(SRC1, SRC2, 0x5555555555555555))
                # dest equals writemask: writemask read before write
                m = machine(mod, k={2: 0xF0F0F0F0F0F0F0F0}, zmm={17: pack(SRC1), 18: pack(SRC2)})
                m.step(dec(mod, [98, 178, 117, 66, 143, 210]))
                self.assertEqual(m.k[2], model(SRC1, SRC2, 0xF0F0F0F0F0F0F0F0))
    def test_anchors(self):
        for mod in MODULES:
            full = (1 << 64) - 1
            # index 0 selects bit0, index 7 selects bit7
            m = machine(mod, k={3: full}, zmm={17: pack([0x01] * 64), 18: pack([0x00] * 64)})
            m.step(dec(mod, [98, 178, 117, 67, 143, 210])); self.assertEqual(m.k[2], full)
            m = machine(mod, k={3: full}, zmm={17: pack([0x01] * 64), 18: pack([0x07] * 64)})
            m.step(dec(mod, [98, 178, 117, 67, 143, 210])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={3: full}, zmm={17: pack([0x80] * 64), 18: pack([0xFF] * 64)})
            m.step(dec(mod, [98, 178, 117, 67, 143, 210])); self.assertEqual(m.k[2], full)
            # only low 3 index bits used, high bits ignored
            m = machine(mod, k={3: full}, zmm={17: pack([0x02] * 64), 18: pack([0xF9] * 64)})
            m.step(dec(mod, [98, 178, 117, 67, 143, 210])); self.assertEqual(m.k[2], full)
            m = machine(mod, k={3: full}, zmm={17: pack([0x00] * 64), 18: pack([0x03] * 64)})
            m.step(dec(mod, [98, 178, 117, 67, 143, 210])); self.assertEqual(m.k[2], 0)
            # writemask clear bits zeroed, never merged with old dest
            m = machine(mod, k={2: full, 3: 0}, zmm={17: pack([0xFF] * 64), 18: pack([0x00] * 64)})
            m.step(dec(mod, [98, 178, 117, 67, 143, 210])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={2: full, 3: 1 << 63}, zmm={17: pack([0xFF] * 64), 18: pack([0x00] * 64)})
            m.step(dec(mod, [98, 178, 117, 67, 143, 210])); self.assertEqual(m.k[2], 1 << 63)
            self.assertEqual(model(SRC1, SRC2, full) & 0xFF, 228)
if __name__ == "__main__": unittest.main()
