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
SRC1 = [128, 127, 255, 0, 129, 1, 254, 64, 128, 127, 255, 0, 129, 1, 254, 64, 128, 127, 255, 0, 129, 1, 254, 64, 128, 127, 255, 0, 129, 1, 254, 64, 128, 127, 255, 0, 129, 1, 254, 64, 128, 127, 255, 0, 129, 1, 254, 64, 128, 127, 255, 0, 129, 1, 254, 64, 128, 127, 255, 0, 129, 1, 254, 64]
SRC2 = [128, 128, 127, 255, 0, 255, 128, 192, 128, 128, 127, 255, 0, 255, 128, 192, 128, 128, 127, 255, 0, 255, 128, 192, 128, 128, 127, 255, 0, 255, 128, 192, 128, 128, 127, 255, 0, 255, 128, 192, 128, 128, 127, 255, 0, 255, 128, 192, 128, 128, 127, 255, 0, 255, 128, 192, 128, 128, 127, 255, 0, 255, 128, 192]
def model(s1, s2, writemask, imm):
    out = 0
    for lane in range(64):
        a = s1[lane] - 256 if s1[lane] >= 128 else s1[lane]
        b = s2[lane] - 256 if s2[lane] >= 128 else s2[lane]
        bit = [a == b, a < b, a <= b, False, a != b, a >= b, a > b, True][imm]
        if bit and (writemask >> lane) & 1: out |= 1 << lane
    return out
class MaskedReg512BothSrcAbove15DestK(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 179, 117, 67, 63, 210, 0], 2, ('x', 18), 275, 7), ([98, 179, 125, 71, 63, 200, 1], 1, ('x', 16), 775, 7), ([98, 147, 5, 65, 63, 255, 7], 7, ('x', 31), 4081, 7), ([98, 179, 21, 69, 63, 220, 2], 3, ('x', 20), 1493, 7), ([98, 147, 93, 66, 63, 237, 3], 5, ('x', 29), 1858, 7), ([98, 179, 29, 70, 63, 227, 4], 4, ('x', 19), 2502, 7), ([98, 179, 101, 68, 63, 246, 5], 6, ('x', 22), 2868, 7), ([98, 147, 61, 65, 63, 208, 6], 2, ('x', 24), 3457, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpcmpb", ("k", a), b, 64, cc, size))
                base = [98, 179, 117, 67, 63, 210, 0]
                bad = []
                for idx, val in [(1, 51), (1, 243), (1, 163), (1, 178), (1, 177), (1, 176), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 195), (3, 35), (3, 3), (3, 99), (3, 83), (3, 75), (3, 64), (4, 64), (4, 0), (4, 38), (5, 146), (5, 18), (5, 194), (6, 8), (6, 255), (6, 248)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in range(8):
                    for mask in [0, (1 << 64) - 1, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, 0x8000000000000001, 0x00000000FFFFFFFF, 0xFFFFFFFF00000000, 0x3C3C3C3C3C3C3C3C]:
                        m = machine(mod, k={2: (1 << 64) - 1, 3: mask}, zmm={17: pack(SRC1), 18: pack(SRC2)})
                        m.step(dec(mod, [98, 179, 117, 67, 63, 210, imm]))
                        self.assertEqual(m.k[2], model(SRC1, SRC2, mask, imm), (imm, hex(mask)))
                        self.assertEqual(m.k[3], mask)
                m = machine(mod, k={7: (1 << 64) - 1}, zmm={16: pack(SRC1)})
                m.step(dec(mod, [98, 179, 125, 71, 63, 200, 1]))
                self.assertEqual(m.k[1], model(SRC1, SRC1, (1 << 64) - 1, 1))
                m = machine(mod, k={1: 0xAAAAAAAAAAAAAAAA}, zmm={31: pack(SRC2)})
                m.step(dec(mod, [98, 147, 5, 65, 63, 255, 7]))
                self.assertEqual(m.k[7], model(SRC2, SRC2, 0xAAAAAAAAAAAAAAAA, 7))
                m = machine(mod, k={5: 0x5555555555555555}, zmm={29: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98, 179, 21, 69, 63, 220, 2]))
                self.assertEqual(m.k[3], model(SRC1, SRC2, 0x5555555555555555, 2))
                # dest equals writemask: writemask read before write
                m = machine(mod, k={2: 0xF0F0F0F0F0F0F0F0}, zmm={17: pack(SRC1), 18: pack(SRC2)})
                m.step(dec(mod, [98, 179, 117, 66, 63, 210, 4]))
                self.assertEqual(m.k[2], model(SRC1, SRC2, 0xF0F0F0F0F0F0F0F0, 4))
    def test_anchors(self):
        for mod in MODULES:
            full = (1 << 64) - 1
            # signed: -128 < 127 true, 127 < -128 false (unsigned would differ)
            m = machine(mod, k={3: full}, zmm={17: pack([0x80] * 64), 18: pack([0x7F] * 64)})
            m.step(dec(mod, [98, 179, 117, 67, 63, 210, 1])); self.assertEqual(m.k[2], full)
            m = machine(mod, k={3: full}, zmm={17: pack([0x7F] * 64), 18: pack([0x80] * 64)})
            m.step(dec(mod, [98, 179, 117, 67, 63, 210, 1])); self.assertEqual(m.k[2], 0)
            # eq / le / neq / nlt / nle on equal bytes
            for imm, want in [(0, full), (2, full), (4, 0), (5, full), (6, 0)]:
                m = machine(mod, k={3: full}, zmm={17: pack([0xFF] * 64), 18: pack([0xFF] * 64)})
                m.step(dec(mod, [98, 179, 117, 67, 63, 210, imm])); self.assertEqual(m.k[2], want, imm)
            # false predicate gives 0, true predicate gives writemask
            m = machine(mod, k={3: full}, zmm={17: pack([0x00] * 64), 18: pack([0x00] * 64)})
            m.step(dec(mod, [98, 179, 117, 67, 63, 210, 3])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={3: 0xAAAAAAAAAAAAAAAA}, zmm={17: pack([0x00] * 64), 18: pack([0xFF] * 64)})
            m.step(dec(mod, [98, 179, 117, 67, 63, 210, 7])); self.assertEqual(m.k[2], 0xAAAAAAAAAAAAAAAA)
            # writemask clear bits zeroed, never merged with old dest
            m = machine(mod, k={2: full, 3: 0}, zmm={17: pack([0x00] * 64), 18: pack([0x00] * 64)})
            m.step(dec(mod, [98, 179, 117, 67, 63, 210, 7])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={2: full, 3: 1 << 63}, zmm={17: pack([0x00] * 64), 18: pack([0x00] * 64)})
            m.step(dec(mod, [98, 179, 117, 67, 63, 210, 7])); self.assertEqual(m.k[2], 1 << 63)
            self.assertEqual(model(SRC1, SRC2, full, 0) & 0xFF, 0b00000001)
            self.assertEqual(model(SRC1, SRC2, full, 1) & 0xFF, 0b00010100)
if __name__ == "__main__": unittest.main()
