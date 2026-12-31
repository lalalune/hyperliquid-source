import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
import transport_hpack_encode_115  # noqa: E402
MODULES = [staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115, transport_hpack_encode_115]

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

# Word blend: writemask bit set -> src2 word, clear -> src1 word
# (merging) or 0 ({z}); old destination is never an input.
SRC1 = [0x1000 + i for i in range(16)]
SRC2 = [0x8000 + 0x111 * i for i in range(16)]
OLD = [0x4000 + i for i in range(16)]
def model(src1, src2, mask, z):
    out = []
    for i in range(16):
        if mask >> i & 1: out.append(src2[i] & 0xFFFF)
        elif z: out.append(0)
        else: out.append(src1[i] & 0xFFFF)
    return packw(out)

class MaskedReg256DestAbove15Vpblendmw(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE2, 0xE5, 0x2A, 0x66, 0xCC], 17, ("x", 4), 3 | 2 << 5, 6), ([0x62, 0x22, 0xE5, 0xA7, 0x66, 0xFC], 31, ("x", 20), 19 | 7 << 5 | 1 << 8, 6), ([0x62, 0xE2, 0xFD, 0x29, 0x66, 0xC0], 16, ("x", 0), 0 | 1 << 5, 6), ([0x62, 0xE2, 0xE5, 0xAA, 0x66, 0xCC], 17, ("x", 4), 3 | 2 << 5 | 1 << 8, 6), ([0x62, 0x82, 0x9D, 0x22, 0x66, 0xCF], 17, ("x", 31), 28 | 2 << 5, 6), ([0x62, 0x22, 0x85, 0x2B, 0x66, 0xC0], 24, ("x", 16), 15 | 3 << 5, 6), ([0x62, 0x42, 0xBD, 0xAD, 0x66, 0xC9], 25, ("x", 9), 8 | 5 << 5 | 1 << 8, 6), ([0x62, 0xA2, 0x85, 0x26, 0x66, 0xE1], 20, ("x", 17), 31 | 6 << 5, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpblendmw", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE2, 0xE5, 0x2A, 0x66, 0xCC]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE1), (1, 0xE0), (1, 0xE3), (1, 0xEA), (1, 0xE6), (2, 0x65), (2, 0xE4), (2, 0xE6), (2, 0xE7), (2, 0xE1), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x28), (4, 0xFF), (4, 0x00), (4, 0x65), (4, 0x67), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFF, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x0F0F, 0x1234]:
                    m = machine(mod, k={2: mask}, ymm={17: packw(OLD) | (0xFF << 256), 3: packw(SRC1), 4: packw(SRC2)})
                    m.step(dec(mod, [0x62, 0xE2, 0xE5, 0x2A, 0x66, 0xCC]))
                    self.assertEqual(m.zmm[17], model(SRC1, SRC2, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(SRC1, SRC2, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, ymm={17: packw(OLD) | (0xFF << 256), 3: packw(SRC1), 4: packw(SRC2)})
                    m.step(dec(mod, [0x62, 0xE2, 0xE5, 0xAA, 0x66, 0xCC]))
                    self.assertEqual(m.zmm[17], model(SRC1, SRC2, mask, 1), hex(mask))
                # mask 0 merging copies src1 exactly, old dest ignored;
                # full mask copies src2 exactly
                m = machine(mod, k={2: 0}, ymm={17: packw(OLD), 3: packw(SRC1), 4: packw(SRC2)})
                m.step(dec(mod, [0x62, 0xE2, 0xE5, 0x2A, 0x66, 0xCC]))
                self.assertEqual(m.zmm[17], packw(SRC1))
                m = machine(mod, k={2: 0xFFFF}, ymm={17: packw(OLD), 3: packw(SRC1), 4: packw(SRC2)})
                m.step(dec(mod, [0x62, 0xE2, 0xE5, 0x2A, 0x66, 0xCC]))
                self.assertEqual(m.zmm[17], packw(SRC2))
                # destination aliasing src1
                m = machine(mod, k={2: 0xAAAA}, ymm={17: packw(SRC1), 4: packw(SRC2)})
                m.step(dec(mod, [0x62, 0xE2, 0xF5, 0x22, 0x66, 0xCC]))
                self.assertEqual(m.zmm[17], model(SRC1, SRC2, 0xAAAA, 0))
                # destination aliasing src2
                m = machine(mod, k={2: 0x5555}, ymm={17: packw(SRC2), 3: packw(SRC1)})
                m.step(dec(mod, [0x62, 0xA2, 0xE5, 0x2A, 0x66, 0xC9]))
                self.assertEqual(m.zmm[17], model(SRC1, SRC2, 0x5555, 0))
                m = machine(mod, k={5: 0x8001}, ymm={25: packw(OLD), 8: packw(SRC1), 9: packw(SRC2)})
                m.step(dec(mod, [0x62, 0x42, 0xBD, 0xAD, 0x66, 0xC9]))
                self.assertEqual(m.zmm[25], model(SRC1, SRC2, 0x8001, 1))
if __name__ == "__main__": unittest.main()
