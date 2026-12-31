import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_admission_gate115  # noqa: E402
import staking_listed_set115  # noqa: E402
import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
MODULES = [staking_admission_gate115, staking_listed_set115, staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115]

class FakeMemory:
    def __init__(self): self.mem = {}
    def write(self, addr, count, value):
        for i in range(count): self.mem[addr + i] = (value >> (8 * i)) & 0xFF
    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0) for i in range(count)), "little")

def dec(mod, raw):
    data = bytes(raw).ljust(16, bytes([0x90]))
    return mod.decode(lambda va, n: data[va:va + n], 0)

def machine(mod, k=None, ymm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (ymm or {}).items():
        m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    return m

def packf(vals):
    out = 0
    for i, v in enumerate(vals):
        b = v if isinstance(v, int) else struct.unpack("<I", struct.pack("<f", v))[0]
        out |= (b & 0xFFFFFFFF) << (32 * i)
    return out

# 213 form: dest = vvvv (multiplier) * old_dest + rm (addend).
# Values chosen so the 132 form (dest * rm + vvvv) and 231 form
# (vvvv * rm + dest) give different results in every lane.
OLD = [2.0, -3.0, 0.5, 10.0, 1.5, -1.25, 4.0, 0.25]
ADD = [1.0, 2.0, -0.5, 3.0, 0.75, 5.0, -2.0, 8.0]
RM = [3.0, 4.0, 8.0, -0.5, 2.0, 2.0, 0.5, -4.0]
RES = [5.0, -2.0, 7.75, 29.5, 3.125, -4.25, -7.5, -2.0]
def model(old, res, mask, z):
    return packf([res[i] if mask >> i & 1 else (0 if z else old[i]) for i in range(8)])

class MaskedReg256DestAbove15Vfmadd213ps(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE2, 0x65, 0x2A, 0xA8, 0xCC], 17, ("x", 4), 3 | 2 << 5, 6), ([0x62, 0x22, 0x65, 0xA7, 0xA8, 0xFC], 31, ("x", 20), 19 | 7 << 5 | 1 << 8, 6), ([0x62, 0xE2, 0x7D, 0x29, 0xA8, 0xC0], 16, ("x", 0), 0 | 1 << 5, 6), ([0x62, 0xE2, 0x65, 0xAA, 0xA8, 0xCC], 17, ("x", 4), 3 | 2 << 5 | 1 << 8, 6), ([0x62, 0xA2, 0x7D, 0x22, 0xA8, 0xCA], 17, ("x", 18), 16 | 2 << 5, 6), ([0x62, 0x22, 0x05, 0x2B, 0xA8, 0xC0], 24, ("x", 16), 15 | 3 << 5, 6), ([0x62, 0x42, 0x3D, 0xAD, 0xA8, 0xC9], 25, ("x", 9), 8 | 5 << 5 | 1 << 8, 6), ([0x62, 0xA2, 0x05, 0x26, 0xA8, 0xE1], 20, ("x", 17), 31 | 6 << 5, 6) ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vfmadd213ps", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE2, 0x65, 0x2A, 0xA8, 0xCC]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE1), (1, 0xE3), (1, 0xE0), (1, 0xE6), (1, 0xEA), (2, 0xE5), (2, 0x61), (2, 0x64), (2, 0x66), (2, 0x67), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x28), (4, 0x98), (4, 0xB8), (4, 0xA9), (4, 0xA7), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={2: mask}, ymm={17: packf(OLD) | (0xFF << 256), 3: packf(ADD), 4: packf(RM)})
                    m.step(dec(mod, [0x62, 0xE2, 0x65, 0x2A, 0xA8, 0xCC]))
                    self.assertEqual(m.zmm[17], model(OLD, RES, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(OLD, RES, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, ymm={17: packf(OLD) | (0xFF << 256), 3: packf(ADD), 4: packf(RM)})
                    m.step(dec(mod, [0x62, 0xE2, 0x65, 0xAA, 0xA8, 0xCC]))
                    self.assertEqual(m.zmm[17], model(OLD, RES, mask, 1), hex(mask))
                # fused single rounding: unfused float32 product
                # then add would give 0xBF7A3A14 in lane 0
                m = machine(mod, k={2: 0x01}, ymm={17: packf([0xBFBB349C] + OLD[1:]), 3: packf([0x3FB1E2D6] + ADD[1:]), 4: packf([0x3F870D78] + RM[1:])})
                m.step(dec(mod, [0x62, 0xE2, 0x65, 0x2A, 0xA8, 0xCC]))
                self.assertEqual(m.zmm[17] & 0xFFFFFFFF, 0xBF7A3A13)
                self.assertEqual(m.zmm[17] >> 32, packf(OLD) >> 32)
                # inf / NaN / signed zero / overflow
                inf = float("inf"); nan = float("nan")
                m = machine(mod, k={2: 0xFF}, ymm={17: packf([inf, 0.0, -0.0, 0x7F7FFFFF, nan, 2.0, -0.0, 1.0]), 3: packf([2.0, inf, -3.0, 2.0, 2.0, 0.0, 2.0, -inf]), 4: packf([1.0, 1.0, -0.0, 0.0, 1.0, -0.0, -0.0, inf])})
                m.step(dec(mod, [0x62, 0xE2, 0x65, 0x2A, 0xA8, 0xCC]))
                self.assertEqual(m.zmm[17], packf([0x7F800000, 0x7FC00000, 0, 0x7F800000, 0x7FC00000, 0, 0x80000000, 0x7FC00000]))
                # subnormal results round nearest-even
                m = machine(mod, k={2: 0xFF}, ymm={17: packf([1, 3, 5, 7, 0, 0, 0, 0]), 3: packf([0.5] * 8), 4: packf([0.0] * 8)})
                m.step(dec(mod, [0x62, 0xE2, 0x65, 0x2A, 0xA8, 0xCC]))
                self.assertEqual(m.zmm[17], packf([0, 2, 2, 4, 0, 0, 0, 0]))
                # destination aliasing the vvvv multiplier: multiplier is old dest
                m = machine(mod, k={2: 0xFF}, ymm={17: packf(OLD), 4: packf(RM)})
                m.step(dec(mod, [0x62, 0xE2, 0x75, 0x22, 0xA8, 0xCC]))
                self.assertEqual(m.zmm[17], packf([OLD[i] * OLD[i] + RM[i] for i in range(8)]))
                # destination aliasing the r/m addend
                m = machine(mod, k={2: 0xFF}, ymm={17: packf(OLD), 3: packf(ADD)})
                m.step(dec(mod, [0x62, 0xA2, 0x65, 0x2A, 0xA8, 0xC9]))
                self.assertEqual(m.zmm[17], packf([ADD[i] * OLD[i] + OLD[i] for i in range(8)]))
                m = machine(mod, k={5: 0x81}, ymm={25: packf(OLD), 8: packf(ADD), 9: packf(RM)})
                m.step(dec(mod, [0x62, 0x42, 0x3D, 0xAD, 0xA8, 0xC9]))
                self.assertEqual(m.zmm[25], model(OLD, RES, 0x81, 1))
if __name__ == "__main__": unittest.main()
