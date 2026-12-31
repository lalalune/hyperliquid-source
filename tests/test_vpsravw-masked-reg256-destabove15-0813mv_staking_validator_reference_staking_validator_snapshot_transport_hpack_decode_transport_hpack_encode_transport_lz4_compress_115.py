import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
import transport_hpack_encode_115  # noqa: E402
import transport_lz4_compress_115  # noqa: E402
MODULES = [staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115, transport_hpack_encode_115, transport_lz4_compress_115]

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

# Arithmetic right shift per word; count above 15 sign-fills.
SRC1 = [0, 1, -1, 0x7FFF, -32768, 0x4000, -0x4000, 0x1234, -0x1234, 1000, -1000, 0x5555, -0x5556, -2, 32767, -32767]
SRC2 = [0, 1, 1, 15, 15, 2, 2, 4, 4, 3, 3, 16, 16, 100, 0xFFFF, 8]
OLD = [0x1000 + 0x111 * i for i in range(16)]
def model(src1, src2, old, mask, z):
    out = []
    for i in range(16):
        if mask >> i & 1:
            s = src1[i] & 0xFFFF
            s = s - (1 << 16) if s >> 15 else s
            c = src2[i] & 0xFFFF
            out.append((0xFFFF if s < 0 else 0) if c > 15 else (s >> c) & 0xFFFF)
        elif z: out.append(0)
        else: out.append(old[i] & 0xFFFF)
    return packw(out)

class MaskedReg256DestAbove15Vpsravw(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE2, 0xDD, 0x2A, 0x11, 0xCD], 17, ("x", 5), 4 | 2 << 5, 6), ([0x62, 0x22, 0xDD, 0xA7, 0x11, 0xFD], 31, ("x", 21), 20 | 7 << 5 | 1 << 8, 6), ([0x62, 0xE2, 0xFD, 0x29, 0x11, 0xC0], 16, ("x", 0), 0 | 1 << 5, 6), ([0x62, 0xE2, 0xDD, 0xAA, 0x11, 0xCD], 17, ("x", 5), 4 | 2 << 5 | 1 << 8, 6), ([0x62, 0x82, 0xDD, 0x2A, 0x11, 0xCF], 17, ("x", 31), 4 | 2 << 5, 6), ([0x62, 0x22, 0xFD, 0x23, 0x11, 0xC1], 24, ("x", 17), 16 | 3 << 5, 6), ([0x62, 0x42, 0xB5, 0xAD, 0x11, 0xCA], 25, ("x", 10), 9 | 5 << 5 | 1 << 8, 6), ([0x62, 0xA2, 0xF5, 0x26, 0x11, 0xE2], 20, ("x", 18), 17 | 6 << 5, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpsravw", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE2, 0xDD, 0x2A, 0x11, 0xCD]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (1, 0xE0), (1, 0xE6), (1, 0xEA), (2, 0x5D), (2, 0xD9), (2, 0xDC), (2, 0xDE), (2, 0xDF), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x28), (4, 0x10), (4, 0x12), (4, 0x00), (4, 0xFF), (5, 0x8D), (5, 0x4D), (5, 0x0D)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFF, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x0F0F, 0x1234]:
                    m = machine(mod, k={2: mask}, ymm={17: packw(OLD) | (0xFF << 256), 4: packw(SRC1), 5: packw(SRC2)})
                    m.step(dec(mod, [0x62, 0xE2, 0xDD, 0x2A, 0x11, 0xCD]))
                    self.assertEqual(m.zmm[17], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, ymm={17: packw(OLD) | (0xFF << 256), 4: packw(SRC1), 5: packw(SRC2)})
                    m.step(dec(mod, [0x62, 0xE2, 0xDD, 0xAA, 0x11, 0xCD]))
                    self.assertEqual(m.zmm[17], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xFFFF}, ymm={17: packw(OLD), 4: packw(SRC1), 5: packw(SRC2)})
                m.step(dec(mod, [0x62, 0xE2, 0xDD, 0x2A, 0x11, 0xCD]))
                self.assertEqual(m.zmm[17] & 0xFFFF, 0)
                self.assertEqual((m.zmm[17] >> 32) & 0xFFFF, 0xFFFF)
                self.assertEqual((m.zmm[17] >> 48) & 0xFFFF, 0)
                self.assertEqual((m.zmm[17] >> 64) & 0xFFFF, 0xFFFF)
                self.assertEqual((m.zmm[17] >> 176) & 0xFFFF, 0)
                self.assertEqual((m.zmm[17] >> 192) & 0xFFFF, 0xFFFF)
                self.assertEqual((m.zmm[17] >> 224) & 0xFFFF, 0)
                # destination aliasing src1 (vvvv)
                m = machine(mod, k={2: 0xAAAA}, ymm={17: packw(SRC1), 5: packw(SRC2)})
                m.step(dec(mod, [0x62, 0xE2, 0xF5, 0x22, 0x11, 0xCD]))
                self.assertEqual(m.zmm[17], model(SRC1, SRC2, SRC1, 0xAAAA, 0))
                # destination aliasing count source (r/m)
                m = machine(mod, k={2: 0x5555}, ymm={17: packw(SRC2), 4: packw(SRC1)})
                m.step(dec(mod, [0x62, 0xA2, 0xDD, 0x2A, 0x11, 0xC9]))
                self.assertEqual(m.zmm[17], model(SRC1, SRC2, SRC2, 0x5555, 0))
                m = machine(mod, k={5: 0x8001}, ymm={25: packw(OLD), 9: packw(SRC1), 10: packw(SRC2)})
                m.step(dec(mod, [0x62, 0x42, 0xB5, 0xAD, 0x11, 0xCA]))
                self.assertEqual(m.zmm[25], model(SRC1, SRC2, OLD, 0x8001, 1))
if __name__ == "__main__": unittest.main()
