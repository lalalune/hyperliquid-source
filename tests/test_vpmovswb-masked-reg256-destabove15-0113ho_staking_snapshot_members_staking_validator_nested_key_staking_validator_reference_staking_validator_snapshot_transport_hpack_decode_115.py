import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
MODULES = [staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115]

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

WORDS = [127, 128, -129, -128, 1000, -1000, 0, 42, -1, 1, 32767, -32768, 255, -255, 64, -64]
SRC = sum((w & 0xFFFF) << (16 * i) for i, w in enumerate(WORDS))
OLD = 0xFFEEDDCCBBAA99887766554433221100
TRUNC = sum((max(-128, min(127, w)) & 0xFF) << (8 * i) for i, w in enumerate(WORDS))

class MaskedReg256DestAbove15Vpmovswb(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xB2, 0x7E, 0x2A, 0x20, 0xE1], 17, 4, 2, 6),
                    ([0x62, 0x82, 0x7E, 0xAF, 0x20, 0xE7], 31, 20, 7 | 8, 6),
                    ([0x62, 0xB2, 0x7E, 0x29, 0x20, 0xC0], 16, 0, 1, 6),
                    ([0x62, 0xB2, 0x7E, 0xAA, 0x20, 0xE1], 17, 4, 2 | 8, 6),
                    ([0x62, 0x12, 0x7E, 0xAD, 0x20, 0xC9], 25, 9, 5 | 8, 6),
                    ([0x62, 0xA2, 0x7E, 0x2E, 0x20, 0xCC], 20, 17, 6, 6),
                    ([0x62, 0x82, 0x7E, 0x2B, 0x20, 0xC0], 24, 16, 3, 6),
                    ([0x62, 0x22, 0x7E, 0x2A, 0x20, 0xF9], 17, 31, 2, 6),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpmovswb", ("x", a), ("x", b), 16, cc, size))
                base = [0x62, 0xB2, 0x7E, 0x2A, 0x20, 0xE1]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xB3), (1, 0xB0),
                                 (2, 0xFE), (2, 0x76), (2, 0x7D), (2, 0x7C), (2, 0x7F),
                                 (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x28), (3, 0xA0), (3, 0x22),
                                 (4, 0x21), (4, 0x22), (4, 0x31),
                                 (5, 0xA1), (5, 0x61), (5, 0x21)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFF, 0xAAAA, 0x5555, 0x1234, 0x8001, 0x1FFFF]:
                    for zero in [False, True]:
                        p2 = 0xAF if zero else 0x2F
                        m = machine(mod, zmm={31: OLD, 20: SRC}, k={7: mask})
                        m.step(dec(mod, [0x62, 0x82, 0x7E, p2, 0x20, 0xE7]))
                        exp = 0
                        for lane in range(16):
                            if mask >> lane & 1: d = (TRUNC >> (8 * lane)) & 0xFF
                            elif zero: d = 0
                            else: d = (OLD >> (8 * lane)) & 0xFF
                            exp |= d << (8 * lane)
                        self.assertEqual(m.xmm[31], exp, (mask, zero))
                        self.assertEqual(m.zmm[31], exp)
                m = machine(mod, zmm={17: SRC}, k={2: 0xFFFF})
                m.step(dec(mod, [0x62, 0xA2, 0x7E, 0x2A, 0x20, 0xC9]))
                self.assertEqual(m.xmm[17], TRUNC)
if __name__ == "__main__": unittest.main()
