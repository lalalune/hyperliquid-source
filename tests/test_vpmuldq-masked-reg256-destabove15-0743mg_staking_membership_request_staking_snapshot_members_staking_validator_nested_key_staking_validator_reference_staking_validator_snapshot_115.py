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

def machine(mod, k=None, ymm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (ymm or {}).items():
        m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    return m

def packq(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out

# low signed dwords: -2, INT_MIN, 0x7FFFFFFF, -1 ; high dwords are junk, ignored
A = [0xDEADBEEFFFFFFFE, 0x1234567880000000, 0xABCDEF017FFFFFFF, 0x00000000FFFFFFFF]
B = [0x1111111100000003, 0x22222222FFFFFFFF, 0x3333333300000002, 0x4444444480000000]
OLD = [0x4000000000000000 + i for i in range(4)]
def s32(v):
    v &= 0xFFFFFFFF
    return v - (1 << 32) if v >= 0x80000000 else v
def model(a, b, old, mask, z):
    out = []
    for i in range(4):
        if mask >> i & 1:
            out.append((s32(a[i]) * s32(b[i])) & ((1 << 64) - 1))
        elif z: out.append(0)
        else: out.append(old[i])
    return packq(out)

class MaskedReg256DestAbove15Vpmuldq(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE2, 0xE5, 0x2A, 0x28, 0xCC], 17, ("x", 4), 3 | 2 << 5, 6), ([0x62, 0x22, 0xE5, 0xA7, 0x28, 0xFC], 31, ("x", 20), 19 | 7 << 5 | 1 << 8, 6), ([0x62, 0xE2, 0xFD, 0x29, 0x28, 0xC0], 16, ("x", 0), 0 | 1 << 5, 6), ([0x62, 0xE2, 0xE5, 0xAA, 0x28, 0xCC], 17, ("x", 4), 3 | 2 << 5 | 1 << 8, 6), ([0x62, 0x82, 0x9D, 0x22, 0x28, 0xCF], 17, ("x", 31), 28 | 2 << 5, 6), ([0x62, 0x22, 0x85, 0x2B, 0x28, 0xC0], 24, ("x", 16), 15 | 3 << 5, 6), ([0x62, 0x42, 0xBD, 0xAD, 0x28, 0xC9], 25, ("x", 9), 8 | 5 << 5 | 1 << 8, 6), ([0x62, 0xA2, 0x85, 0x26, 0x28, 0xE1], 20, ("x", 17), 31 | 6 << 5, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpmuldq", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE2, 0xE5, 0x2A, 0x28, 0xCC]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (1, 0xE0), (1, 0xE6), (1, 0xEA), (2, 0x65), (2, 0xE1), (2, 0xE4), (2, 0xE6), (2, 0xE7), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0xF4), (4, 0xFF), (4, 0x00), (4, 0x8C), (4, 0x8E), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xF, 0xA, 0x5, 0x9, 0x6, 0x1, 0x8, 0x3, 0xFFF5, 0xFFFF]:
                    m = machine(mod, k={2: mask}, ymm={17: packq(OLD) | (0xFF << 256), 3: packq(A), 4: packq(B)})
                    m.step(dec(mod, [0x62, 0xE2, 0xE5, 0x2A, 0x28, 0xCC]))
                    self.assertEqual(m.zmm[17], model(A, B, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(A, B, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, ymm={17: packq(OLD) | (0xFF << 256), 3: packq(A), 4: packq(B)})
                    m.step(dec(mod, [0x62, 0xE2, 0xE5, 0xAA, 0x28, 0xCC]))
                    self.assertEqual(m.zmm[17], model(A, B, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xF}, ymm={17: packq(OLD), 3: packq(A), 4: packq(B)})
                m.step(dec(mod, [0x62, 0xE2, 0xE5, 0x2A, 0x28, 0xCC]))
                self.assertEqual(m.zmm[17] & ((1 << 64) - 1), (-2 * 3) & ((1 << 64) - 1))
                self.assertEqual((m.zmm[17] >> 64) & ((1 << 64) - 1), 0x80000000)
                self.assertEqual((m.zmm[17] >> 128) & ((1 << 64) - 1), 0x7FFFFFFF * 2)
                self.assertEqual((m.zmm[17] >> 192) & ((1 << 64) - 1), 0x80000000)
                # destination aliasing src1: src1 is old dest, read before write
                m = machine(mod, k={2: 0xA}, ymm={17: packq(A), 4: packq(B)})
                m.step(dec(mod, [0x62, 0xE2, 0xF5, 0x22, 0x28, 0xCC]))
                self.assertEqual(m.zmm[17], model(A, B, A, 0xA, 0))
                # destination aliasing src2
                m = machine(mod, k={2: 0x5}, ymm={17: packq(B), 3: packq(A)})
                m.step(dec(mod, [0x62, 0xA2, 0xE5, 0x2A, 0x28, 0xC9]))
                self.assertEqual(m.zmm[17], model(A, B, B, 0x5, 0))
                m = machine(mod, k={5: 0x9}, ymm={25: packq(OLD), 8: packq(A), 9: packq(B)})
                m.step(dec(mod, [0x62, 0x42, 0xBD, 0xAD, 0x28, 0xC9]))
                self.assertEqual(m.zmm[25], model(A, B, OLD, 0x9, 1))
if __name__ == "__main__": unittest.main()
