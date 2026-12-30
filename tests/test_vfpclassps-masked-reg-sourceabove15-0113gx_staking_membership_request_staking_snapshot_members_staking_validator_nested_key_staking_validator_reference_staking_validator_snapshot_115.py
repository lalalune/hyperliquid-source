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

def machine(mod, k=None, xmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (xmm or {}).items(): m.xmm[i] = v
    for i, v in (k or {}).items(): m.k[i] = v
    return m

QNAN = 0x7FC00000; SNAN = 0x7FA00000
PZERO = 0; NZERO = 0x80000000
PINF = 0x7F800000; NINF = 0xFF800000
PDEN = 1; NDEN = 0x80000001
PPOS = 0x3FC00000; NPOS = 0xBFC00000
def pack(lo, hi): return lo | hi << 32 | lo << 64 | hi << 96

class MaskedRegSourceAbove15Vfpclassps(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xB3, 0x7D, 0x0B, 0x66, 0xD1, 0x5A], 2, 17, 0x5A | 3 << 8),
                    ([0x62, 0x93, 0x7D, 0x0F, 0x66, 0xFF, 0xFF], 7, 31, 0xFF | 7 << 8),
                    ([0x62, 0xB3, 0x7D, 0x09, 0x66, 0xC8, 0x00], 1, 16, 0 | 1 << 8),
                    ([0x62, 0x93, 0x7D, 0x0B, 0x66, 0xD8, 0x01], 3, 24, 1 | 3 << 8),
                    ([0x62, 0x93, 0x7D, 0x0D, 0x66, 0xE9, 0x80], 5, 25, 0x80 | 5 << 8),
                    ([0x62, 0xB3, 0x7D, 0x0E, 0x66, 0xF4, 0x3C], 6, 20, 0x3C | 6 << 8),
                ]
                for raw, a, b, cc in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vfpclassps", ("k", a), ("x", b), 16, cc, 7))
                base = [0x62, 0xB3, 0x7D, 0x0B, 0x66, 0xD1, 0x5A]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0x33), (1, 0xA3), (1, 0xB2), (1, 0xB7), (2, 0xFD), (2, 0xF5), (2, 0xF4), (2, 0xFC), (3, 0x08), (3, 0x8B), (3, 0x2B), (3, 0x4B), (3, 0x1B), (4, 0x67), (4, 0x65), (5, 0x91), (5, 0x51), (5, 0x11)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                pairs = [(QNAN, PZERO), (NZERO, PINF), (NINF, PDEN), (NPOS, SNAN), (PPOS, NDEN)]
                for lo, hi in pairs:
                    for imm in [0, 1, 2, 4, 8, 16, 32, 64, 128, 0xFF, 0x5A]:
                        for mask in [0, 1, 2, 3, 0xFF]:
                            m = machine(mod, k={2: 0xFFFF, 3: mask}, xmm={17: pack(lo, hi)})
                            m.step(dec(mod, [0x62, 0xB3, 0x7D, 0x0B, 0x66, 0xD1, imm]))
                            def hit(bits):
                                sign = bits >> 31; exp = (bits >> 23) & 0xFF; frac = bits & 0x7FFFFF
                                if exp == 0xFF and frac: cls = 1 if frac >> 22 & 1 else 128
                                elif exp == 0 and not frac: cls = 4 if sign else 2
                                elif exp == 0xFF: cls = 16 if sign else 8
                                elif exp == 0: cls = 32 | (64 if sign else 0)
                                elif sign: cls = 64
                                else: cls = 0
                                return bool(imm & cls)
                            exp = ((hit(lo) | hit(hi) << 1) * 5) & mask & 15
                            self.assertEqual(m.k[2], exp, (lo, hi, imm, mask))
                m = machine(mod, k={7: 3}, xmm={31: pack(QNAN, QNAN)})
                m.step(dec(mod, [0x62, 0x93, 0x7D, 0x0F, 0x66, 0xFF, 0xFF]))
                self.assertEqual(m.k[7], 3)
                m = machine(mod, k={1: 0}, xmm={16: pack(PZERO, NZERO)})
                m.step(dec(mod, [0x62, 0xB3, 0x7D, 0x09, 0x66, 0xC8, 0xFF]))
                self.assertEqual(m.k[1], 0)
if __name__ == "__main__": unittest.main()
