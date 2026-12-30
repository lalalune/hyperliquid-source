import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_listed_set115  # noqa: E402
import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
MODULES = [staking_listed_set115, staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115]

class FakeMemory:
    def __init__(self): self.mem = {}
    def write(self, addr, count, value):
        for i in range(count): self.mem[addr + i] = (value >> (8 * i)) & 0xFF
    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0) for i in range(count)), "little")

def dec(mod, raw):
    data = bytes(raw).ljust(16, bytes([0x90]))
    return mod.decode(lambda va, n: data[va:va + n], 0)

def machine(mod, zmm=None, k=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.k = [0] * 8; m.zmm = [0] * 32
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (zmm or {}).items(): m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    return m

SRC = (0xABCDEF01 << 96) | (0x0000FFFF << 64) | (0xFFFF8001 << 32) | 0x12345678
OLD = (0x0FF0EEDDCCBBAA99 << 64) | 0x8877665544332211 | (0xFF << 300)
TRUNC = 0xEF01FFFF80015678

class MaskedRegDestAbove15Vpmovdw(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xB2, 0x7E, 0x0A, 0x33, 0xE9], 17, 5, 2, 6),
                    ([0x62, 0xB2, 0x7E, 0x8A, 0x33, 0xE9], 17, 5, 2 | 8, 6),
                    ([0x62, 0x02, 0x7E, 0x8B, 0x33, 0xD1], 25, 26, 3 | 8, 6),
                    ([0x62, 0x02, 0x7E, 0x8F, 0x33, 0xF7], 31, 30, 7 | 8, 6),
                    ([0x62, 0xB2, 0x7E, 0x09, 0x33, 0xC0], 16, 0, 1, 6),
                    ([0x62, 0x12, 0x7E, 0x09, 0x33, 0xC0], 24, 8, 1, 6),
                    ([0x62, 0xA2, 0x7E, 0x0A, 0x33, 0xE9], 17, 21, 2, 6),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpmovdw", ("x", a), ("x", b), 8, cc, size))
                base = [0x62, 0xB2, 0x7E, 0x0A, 0x33, 0xE9]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xB3), (1, 0xB0), (1, 0xB1), (1, 0xB7),
                                 (2, 0xFE), (2, 0x76), (2, 0x7D), (2, 0x7C), (2, 0x7F),
                                 (3, 0x2A), (3, 0x4A), (3, 0x6A), (3, 0x1A), (3, 0x08), (3, 0x80), (3, 0x02),
                                 (4, 0x32), (4, 0x34), (4, 0x23), (4, 0x13),
                                 (5, 0xA9), (5, 0x69), (5, 0x29)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 1, 2, 4, 8, 5, 0xA, 0xF, 0x10, 0xF0, 0xFF]:
                    for zero in [False, True]:
                        p2 = 0x8F if zero else 0x0F
                        m = machine(mod, zmm={31: OLD, 30: SRC}, k={7: mask})
                        m.step(dec(mod, [0x62, 0x02, 0x7E, p2, 0x33, 0xF7]))
                        exp = 0
                        for lane in range(4):
                            if mask >> lane & 1:
                                d = (TRUNC >> (16 * lane)) & 0xFFFF
                            elif zero:
                                d = 0
                            else:
                                d = (OLD >> (16 * lane)) & 0xFFFF
                            exp |= d << (16 * lane)
                        self.assertEqual(m.zmm[31], exp, (mask, zero))
                        self.assertEqual(m.xmm[31], exp)
                # alias dest==source (xmm17 both): encode dest17 src17
                # src17: reg1 R=1 R'=0 -> P0 bit4=0, dest17 bit6=0 B=1 -> 0xA2, ModRM C9? reg1 rm1 = 0xC9
                m = machine(mod, zmm={17: SRC}, k={2: 5})
                m.step(dec(mod, [0x62, 0xA2, 0x7E, 0x0A, 0x33, 0xC9]))
                self.assertEqual(m.xmm[17], 0x5678 | (0x1234 << 16) | (0xFFFF << 32) | (0xFFFF << 48))
                # truncation extremes dest17 src5 mask15 zeroing: no saturation
                m = machine(mod, zmm={17: OLD, 5: (0x00008000 << 96) | (0x7FFFFFFF << 64) | (0x80000000 << 32) | 0xFFFFFFFF}, k={2: 15})
                m.step(dec(mod, [0x62, 0xB2, 0x7E, 0x8A, 0x33, 0xE9]))
                self.assertEqual(m.xmm[17], (0x8000 << 48) | (0xFFFF << 32) | (0x0000 << 16) | 0xFFFF)
                # second pair dest17 src5 mask3
                m = machine(mod, zmm={17: OLD, 5: SRC}, k={2: 15})
                m.step(dec(mod, [0x62, 0xB2, 0x7E, 0x0A, 0x33, 0xE9]))
                self.assertEqual(m.xmm[17], TRUNC)
                self.assertEqual(m.zmm[17], TRUNC)
if __name__ == "__main__":
    unittest.main()
