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

def packd(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out

DATA = [0x80000000, 0xFFFFFFFF, 0x12345678, 0xDEADBEEF, 0x00000001, 0xA5A5A5A5, 0x80000001, 0x7FFFFFFF]
COUNT = [0, 1, 31, 32, 255, 0x100, 0xFFFFFFFF, 8]
OLD = [0x11111111 * (i + 1) & 0xFFFFFFFF for i in range(8)]
def model(data, count, old, mask, z):
    out = []
    for i in range(8):
        if mask >> i & 1:
            out.append(0 if count[i] > 31 else (data[i] & 0xFFFFFFFF) >> count[i])
        elif z: out.append(0)
        else: out.append(old[i])
    return packd(out)

class MaskedReg256DestAbove15Vpsrlvd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE2, 0x5D, 0x2A, 0x45, 0xCD], 17, ("x", 5), 4 | 2 << 5, 6), ([0x62, 0x22, 0x5D, 0xA7, 0x45, 0xFD], 31, ("x", 21), 20 | 7 << 5 | 1 << 8, 6), ([0x62, 0xE2, 0x7D, 0x29, 0x45, 0xC0], 16, ("x", 0), 0 | 1 << 5, 6), ([0x62, 0xE2, 0x5D, 0xAA, 0x45, 0xCD], 17, ("x", 5), 4 | 2 << 5 | 1 << 8, 6), ([0x62, 0x82, 0x05, 0x22, 0x45, 0xCF], 17, ("x", 31), 31 | 2 << 5, 6), ([0x62, 0x22, 0x7D, 0x23, 0x45, 0xC0], 24, ("x", 16), 16 | 3 << 5, 6), ([0x62, 0x42, 0x35, 0xAD, 0x45, 0xCA], 25, ("x", 10), 9 | 5 << 5 | 1 << 8, 6), ([0x62, 0xA2, 0x75, 0x26, 0x45, 0xE2], 20, ("x", 18), 17 | 6 << 5, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpsrlvd", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE2, 0x5D, 0x2A, 0x45, 0xCD]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE1), (1, 0xE3), (1, 0xE0), (1, 0xE6), (1, 0xEA), (2, 0xDD), (2, 0x59), (2, 0x5C), (2, 0x5E), (2, 0x5F), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x28), (4, 0x44), (4, 0x46), (4, 0x00), (4, 0xFF), (5, 0x4D), (5, 0x0D), (5, 0x8D)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={2: mask}, ymm={17: packd(OLD) | (0xFF << 256), 4: packd(DATA), 5: packd(COUNT)})
                    m.step(dec(mod, [0x62, 0xE2, 0x5D, 0x2A, 0x45, 0xCD]))
                    self.assertEqual(m.zmm[17], model(DATA, COUNT, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(DATA, COUNT, mask and OLD or OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, ymm={17: packd(OLD) | (0xFF << 256), 4: packd(DATA), 5: packd(COUNT)})
                    m.step(dec(mod, [0x62, 0xE2, 0x5D, 0xAA, 0x45, 0xCD]))
                    self.assertEqual(m.zmm[17], model(DATA, COUNT, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xFF}, ymm={17: packd(OLD), 4: packd(DATA), 5: packd(COUNT)})
                m.step(dec(mod, [0x62, 0xE2, 0x5D, 0x2A, 0x45, 0xCD]))
                self.assertEqual(m.zmm[17] & 0xFFFFFFFF, 0x80000000)
                self.assertEqual((m.zmm[17] >> 32) & 0xFFFFFFFF, 0x7FFFFFFF)
                self.assertEqual((m.zmm[17] >> 64) & 0xFFFFFFFF, 0)
                self.assertEqual((m.zmm[17] >> 96) & 0xFFFFFFFF, 0)
                # dest aliasing src1 data
                m = machine(mod, k={2: 0xAA}, ymm={17: packd(DATA), 5: packd(COUNT)})
                m.step(dec(mod, [0x62, 0xE2, 0x75, 0x22, 0x45, 0xCD]))
                self.assertEqual(m.zmm[17], model(DATA, COUNT, DATA, 0xAA, 0))
                # dest aliasing src2 counts
                m = machine(mod, k={2: 0x55}, ymm={17: packd(COUNT), 4: packd(DATA)})
                m.step(dec(mod, [0x62, 0xA2, 0x5D, 0x2A, 0x45, 0xC9]))
                self.assertEqual(m.zmm[17], model(DATA, COUNT, COUNT, 0x55, 0))
                m = machine(mod, k={5: 0x81}, ymm={25: packd(OLD), 9: packd(DATA), 10: packd(COUNT)})
                m.step(dec(mod, [0x62, 0x42, 0x35, 0xAD, 0x45, 0xCA]))
                self.assertEqual(m.zmm[25], model(DATA, COUNT, OLD, 0x81, 1))
if __name__ == "__main__": unittest.main()
