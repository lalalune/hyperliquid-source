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

def packw(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out

# src1 words (high concatenation part), count words (low 4 bits used,
# incl 16/31/0xFFF2 wrapping to 0/15/2), old dest words (low part)
A = [0x1234, 0xABCD, 0x8001, 0xFFFF, 0x0001, 0x7F80, 0xDEAD, 0xBEEF, 0x1111, 0x2222, 0x3333, 0x4444, 0x5555, 0x6666, 0x7777, 0x8888]
B = [0, 1, 4, 15, 16, 31, 0xFFF2, 8, 3, 7, 12, 0x10, 0x1F, 5, 9, 14]
OLD = [0x9000, 0x8765, 0x0F0F, 0xF0F0, 0xAAAA, 0x5555, 0x1234, 0xCDEF, 0x0102, 0x0304, 0x0506, 0x0708, 0x090A, 0x0B0C, 0x0D0E, 0x0F10]
def model(a, b, old, mask, z):
    out = []
    for i in range(16):
        if mask >> i & 1:
            out.append((((a[i] & 0xFFFF) << 16 | (old[i] & 0xFFFF)) >> (b[i] & 0xF)) & 0xFFFF)
        elif z: out.append(0)
        else: out.append(old[i] & 0xFFFF)
    return packw(out)

class MaskedReg256DestAbove15Vpshrdvw(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE2, 0xE5, 0x2A, 0x72, 0xCC], 17, ("x", 4), 3 | 2 << 5, 6), ([0x62, 0x22, 0xE5, 0xA7, 0x72, 0xFC], 31, ("x", 20), 19 | 7 << 5 | 1 << 8, 6), ([0x62, 0xE2, 0xFD, 0x29, 0x72, 0xC0], 16, ("x", 0), 0 | 1 << 5, 6), ([0x62, 0xE2, 0xE5, 0xAA, 0x72, 0xCC], 17, ("x", 4), 3 | 2 << 5 | 1 << 8, 6), ([0x62, 0x82, 0x9D, 0x22, 0x72, 0xCF], 17, ("x", 31), 28 | 2 << 5, 6), ([0x62, 0x22, 0x85, 0x2B, 0x72, 0xC0], 24, ("x", 16), 15 | 3 << 5, 6), ([0x62, 0x42, 0xBD, 0xAD, 0x72, 0xC9], 25, ("x", 9), 8 | 5 << 5 | 1 << 8, 6), ([0x62, 0xA2, 0x85, 0x26, 0x72, 0xE1], 20, ("x", 17), 31 | 6 << 5, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpshrdvw", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE2, 0xE5, 0x2A, 0x72, 0xCC]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (1, 0xE0), (1, 0xE6), (1, 0xEA), (2, 0x65), (2, 0xE1), (2, 0xE4), (2, 0xE6), (2, 0xE7), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0xF4), (3, 0x28), (4, 0x71), (4, 0x73), (4, 0x40), (4, 0x00), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFF, 0xAAAA, 0x5555, 0x8001, 0x1234, 0xFF00, 0x00FF, 0x0009, 0x1FFFF, 0xFFFF0000]:
                    m = machine(mod, k={2: mask}, ymm={17: packw(OLD) | (0xFF << 256), 3: packw(A), 4: packw(B)})
                    m.step(dec(mod, [0x62, 0xE2, 0xE5, 0x2A, 0x72, 0xCC]))
                    self.assertEqual(m.zmm[17], model(A, B, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(A, B, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, ymm={17: packw(OLD) | (0xFF << 256), 3: packw(A), 4: packw(B)})
                    m.step(dec(mod, [0x62, 0xE2, 0xE5, 0xAA, 0x72, 0xCC]))
                    self.assertEqual(m.zmm[17], model(A, B, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xFFFF}, ymm={17: packw(OLD), 3: packw(A), 4: packw(B)})
                m.step(dec(mod, [0x62, 0xE2, 0xE5, 0x2A, 0x72, 0xCC]))
                self.assertEqual([m.zmm[17] >> (16 * i) & 0xFFFF for i in range(8)],
                    [0x9000, 0xC3B2, 0x10F0, 0xFFFF, 0xAAAA, 0xFF00, 0x448D, 0xEFCD])
                self.assertEqual([m.zmm[17] >> (16 * i) & 0xFFFF for i in range(8, 16)],
                    [0x2020, 0x4406, 0x3330, 0x0708, 0xAAAA, 0x3058, 0xBB86, 0x2220])
                # destination aliasing src1: src1 is old dest, read before write
                m = machine(mod, k={2: 0xAAAA}, ymm={17: packw(OLD), 4: packw(B)})
                m.step(dec(mod, [0x62, 0xE2, 0xF5, 0x22, 0x72, 0xCC]))
                self.assertEqual(m.zmm[17], model(OLD, B, OLD, 0xAAAA, 0))
                # destination aliasing count source: counts are old dest words
                m = machine(mod, k={2: 0x5555}, ymm={17: packw(OLD), 3: packw(A)})
                m.step(dec(mod, [0x62, 0xA2, 0xE5, 0x2A, 0x72, 0xC9]))
                self.assertEqual(m.zmm[17], model(A, OLD, OLD, 0x5555, 0))
                m = machine(mod, k={5: 0x8001}, ymm={25: packw(OLD), 8: packw(A), 9: packw(B)})
                m.step(dec(mod, [0x62, 0x42, 0xBD, 0xAD, 0x72, 0xC9]))
                self.assertEqual(m.zmm[25], model(A, B, OLD, 0x8001, 1))
if __name__ == "__main__": unittest.main()
