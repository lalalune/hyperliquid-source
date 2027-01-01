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
BITS = 16; LANES = 32; LMASK = (1 << BITS) - 1
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & LMASK) << (BITS * i)
    return out
S1 = [4096, 4369, 4642, 4915, 5188, 5461, 5734, 6007, 6280, 6553, 6826, 7099, 7372, 7645, 7918, 8191, 8464, 8737, 9010, 9283, 9556, 9829, 10102, 10375, 10648, 10921, 11194, 11467, 11740, 12013, 12286, 12559]
S2 = [32768, 33027, 33286, 33545, 33804, 34063, 34322, 34581, 34840, 35099, 35358, 35617, 35876, 36135, 36394, 36653, 36912, 37171, 37430, 37689, 37948, 38207, 38466, 38725, 38984, 39243, 39502, 39761, 40020, 40279, 40538, 40797]
OLD = [16384, 16679, 16974, 17269, 17564, 17859, 18154, 18449, 18744, 19039, 19334, 19629, 19924, 20219, 20514, 20809, 21104, 21399, 21694, 21989, 22284, 22579, 22874, 23169, 23464, 23759, 24054, 24349, 24644, 24939, 25234, 25529]
def model(s1, s2, old, mask, z, imm):
    out = []
    for lane in range(LANES):
        base, off = lane // 8 * 8, lane % 8
        sel = off if off < 4 else 4 + (imm >> (2 * (off - 4)) & 3)
        if mask >> lane & 1: out.append(s2[base + sel])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [([98, 225, 126, 74, 112, 204, 27], 17, ('x', 4), 434, 7), ([98, 225, 126, 202, 112, 204, 228], 17, ('x', 4), 3658, 7), ([98, 33, 126, 207, 112, 252, 0], 31, ('x', 20), 15, 7), ([98, 225, 126, 73, 112, 192, 255], 16, ('x', 0), 4081, 7), ([98, 129, 126, 74, 112, 207, 27], 17, ('x', 31), 434, 7), ([98, 33, 126, 75, 112, 192, 85], 24, ('x', 16), 1363, 7), ([98, 65, 126, 205, 112, 201, 228], 25, ('x', 9), 3661, 7), ([98, 161, 126, 78, 112, 225, 27], 20, ('x', 17), 438, 7), ([98, 161, 126, 74, 112, 201, 228], 17, ('x', 17), 3650, 7), ([98, 1, 126, 76, 112, 244, 27], 30, ('x', 28), 436, 7)]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpshufhw", ("x", a), b, 64, cc, size))
                base = [98, 225, 126, 74, 112, 204, 27]
                bad = []
                for idx, val in [(1, 224), (1, 226), (1, 227), (1, 241), (2, 254), (2, 122), (2, 124), (2, 125), (2, 127), (2, 118), (2, 62), (2, 6), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (3, 66), (4, 113), (4, 111), (4, 16), (4, 0), (5, 12), (5, 76), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 4294967295, 2863311530, 1431655765, 2147483649, 1010580540, 8589934591, 1099511627775]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 225, 126, 74, 112, 204, 27]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0, 0x1B), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0, 0x1B) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 225, 126, 202, 112, 204, 228]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1, 0xE4), hex(mask))
                m = machine(mod, k={2: 0xb0b0b0b0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 161, 126, 74, 112, 201, 228]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xb0b0b0b0, 0, 0xE4))
                m = machine(mod, k={5: 0xc0c0c0c0}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 65, 126, 205, 112, 201, 228]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xc0c0c0c0, 1, 0xE4))
                m = machine(mod, k={7: 0xf0f0f0f0}, zmm={31: pack(OLD), 16: pack(S1), 20: pack(S1)})
                m.step(dec(mod, [98, 33, 126, 207, 112, 252, 0]))
                self.assertEqual(m.zmm[31], model(S1, S1, OLD, 0xf0f0f0f0, 1, 0x00))
if __name__ == "__main__": unittest.main()
