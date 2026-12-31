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

SRC1 = [32767, -32768, 32767, -32768, 0, 1, -1, 100, -100, 30000, -30000, 12345, -12345, 32766, -32767, 5]
SRC2 = [-1, 1, -32768, 32767, 0, -1, 1, -200, 200, -5000, 5000, -12345, 12345, -2, 2, 10]
OLD = [0x4000 + i for i in range(16)]
def model(src1, src2, old, mask, z):
    out = []
    for i in range(16):
        if mask >> i & 1:
            out.append(min(32767, max(-32768, src1[i] - src2[i])))
        elif z: out.append(0)
        else: out.append(old[i])
    return packw(out)

class MaskedReg256DestAbove15Vpsubsw(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE1, 0x65, 0x2A, 0xE9, 0xCC], 17, ("x", 4), 3 | 2 << 5, 6), ([0x62, 0x21, 0x65, 0xA7, 0xE9, 0xFC], 31, ("x", 20), 19 | 7 << 5 | 1 << 8, 6), ([0x62, 0xE1, 0x7D, 0x29, 0xE9, 0xC0], 16, ("x", 0), 0 | 1 << 5, 6), ([0x62, 0xE1, 0x65, 0xAA, 0xE9, 0xCC], 17, ("x", 4), 3 | 2 << 5 | 1 << 8, 6), ([0x62, 0x81, 0x1D, 0x22, 0xE9, 0xCF], 17, ("x", 31), 28 | 2 << 5, 6), ([0x62, 0x21, 0x05, 0x2B, 0xE9, 0xC0], 24, ("x", 16), 15 | 3 << 5, 6), ([0x62, 0x41, 0x3D, 0xAD, 0xE9, 0xC9], 25, ("x", 9), 8 | 5 << 5 | 1 << 8, 6), ([0x62, 0xA1, 0x05, 0x26, 0xE9, 0xE1], 20, ("x", 17), 31 | 6 << 5, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpsubsw", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE1, 0x65, 0x2A, 0xE9, 0xCC]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE3), (1, 0xE2), (1, 0xE0), (1, 0xE5), (1, 0xE9), (2, 0xE5), (2, 0x61), (2, 0x64), (2, 0x66), (2, 0x67), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x28), (4, 0xFF), (4, 0x00), (4, 0xE8), (4, 0xEA), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFF, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x0F0F, 0x1234]:
                    m = machine(mod, k={2: mask}, ymm={17: packw(OLD) | (0xFF << 256), 3: packw(SRC1), 4: packw(SRC2)})
                    m.step(dec(mod, [0x62, 0xE1, 0x65, 0x2A, 0xE9, 0xCC]))
                    self.assertEqual(m.zmm[17], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, ymm={17: packw(OLD) | (0xFF << 256), 3: packw(SRC1), 4: packw(SRC2)})
                    m.step(dec(mod, [0x62, 0xE1, 0x65, 0xAA, 0xE9, 0xCC]))
                    self.assertEqual(m.zmm[17], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xFFFF}, ymm={17: packw(OLD), 3: packw(SRC1), 4: packw(SRC2)})
                m.step(dec(mod, [0x62, 0xE1, 0x65, 0x2A, 0xE9, 0xCC]))
                # signed saturation at both rails, never wraparound
                self.assertEqual(m.zmm[17] & 0xFFFF, 32767)
                self.assertEqual((m.zmm[17] >> 16) & 0xFFFF, 0x8000)
                self.assertEqual((m.zmm[17] >> 32) & 0xFFFF, 32767)
                self.assertEqual((m.zmm[17] >> 48) & 0xFFFF, 0x8000)
                self.assertEqual((m.zmm[17] >> 64) & 0xFFFF, 0)
                self.assertEqual((m.zmm[17] >> 240) & 0xFFFF, (-5) & 0xFFFF)
                # destination aliasing src1 minuend: read before write
                m = machine(mod, k={2: 0xAAAA}, ymm={17: packw(SRC1), 4: packw(SRC2)})
                m.step(dec(mod, [0x62, 0xE1, 0x75, 0x22, 0xE9, 0xCC]))
                self.assertEqual(m.zmm[17], model(SRC1, SRC2, SRC1, 0xAAAA, 0))
                # destination aliasing src2 subtrahend
                m = machine(mod, k={2: 0x5555}, ymm={17: packw(SRC2), 3: packw(SRC1)})
                m.step(dec(mod, [0x62, 0xA1, 0x65, 0x2A, 0xE9, 0xC9]))
                self.assertEqual(m.zmm[17], model(SRC1, SRC2, SRC2, 0x5555, 0))
                m = machine(mod, k={5: 0x8001}, ymm={25: packw(OLD), 8: packw(SRC1), 9: packw(SRC2)})
                m.step(dec(mod, [0x62, 0x41, 0x3D, 0xAD, 0xE9, 0xC9]))
                self.assertEqual(m.zmm[25], model(SRC1, SRC2, OLD, 0x8001, 1))
if __name__ == "__main__": unittest.main()
