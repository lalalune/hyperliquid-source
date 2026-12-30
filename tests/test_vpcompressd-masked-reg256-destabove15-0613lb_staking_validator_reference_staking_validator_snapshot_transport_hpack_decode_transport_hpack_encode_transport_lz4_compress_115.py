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

SRC = [0x11111111, 0x22222222, 0x80000003, 0xDEADBEEF, 0x00000000, 0xFFFFFFFF, 0x12345678, 0x9ABCDEF0]
OLD = [0xA0A0A0A0 + i for i in range(8)]
def model(src, old, mask, z):
    sel = [src[i] for i in range(8) if (mask & 0xFF) >> i & 1]
    out = sel + ([0] * (8 - len(sel)) if z else old[len(sel):])
    return packd(out)

class MaskedReg256DestAbove15Vpcompressd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xB2, 0x7D, 0x2B, 0x8B, 0xC8], 16, ("x", 1), 3, 6), ([0x62, 0x82, 0x7D, 0xAF, 0x8B, 0xE7], 31, ("x", 20), 7 | 1 << 3, 6), ([0x62, 0xB2, 0x7D, 0x29, 0x8B, 0xC0], 16, ("x", 0), 1, 6), ([0x62, 0xB2, 0x7D, 0xAB, 0x8B, 0xC8], 16, ("x", 1), 3 | 1 << 3, 6), ([0x62, 0x22, 0x7D, 0x2A, 0x8B, 0xF9], 17, ("x", 31), 2, 6), ([0x62, 0x12, 0x7D, 0x2D, 0x8B, 0xC8], 24, ("x", 9), 5, 6), ([0x62, 0x12, 0x7D, 0xAD, 0x8B, 0xC1], 25, ("x", 8), 5 | 1 << 3, 6), ([0x62, 0xA2, 0x7D, 0x2E, 0x8B, 0xCC], 20, ("x", 17), 6, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpcompressd", ("x", a), b, 32, cc, size))
                base = [0x62, 0xB2, 0x7D, 0x2B, 0x8B, 0xC8]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xBA), (1, 0xB6), (1, 0xB1), (1, 0xB3), (1, 0xB0), (2, 0xFD), (2, 0x75), (2, 0x7C), (2, 0x7E), (2, 0x79), (2, 0x3D), (3, 0x0B), (3, 0x4B), (3, 0x6B), (3, 0x3B), (3, 0x23), (3, 0x28), (4, 0x89), (4, 0xFF), (5, 0x48), (5, 0x08), (5, 0x88)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C, 0xA5, 0x01, 0x80, 0x5A]:
                    m = machine(mod, k={3: mask}, ymm={16: packd(OLD) | (0xFF << 256), 1: packd(SRC)})
                    m.step(dec(mod, [0x62, 0xB2, 0x7D, 0x2B, 0x8B, 0xC8]))
                    self.assertEqual(m.zmm[16], model(SRC, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[16], model(SRC, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={3: mask}, ymm={16: packd(OLD) | (0xFF << 256), 1: packd(SRC)})
                    m.step(dec(mod, [0x62, 0xB2, 0x7D, 0xAB, 0x8B, 0xC8]))
                    self.assertEqual(m.zmm[16], model(SRC, OLD, mask, 1), hex(mask))
                # mask bits above the 8 dword bits are ignored
                m = machine(mod, k={3: 0xFFFFFF0F}, ymm={16: packd(OLD), 1: packd(SRC)})
                m.step(dec(mod, [0x62, 0xB2, 0x7D, 0x2B, 0x8B, 0xC8]))
                self.assertEqual(m.zmm[16], model(SRC, OLD, 0x0F, 0))
                # spot check: mask 0xAA packs source dwords 1,3,5,7 low
                m = machine(mod, k={3: 0xAA}, ymm={16: packd(OLD), 1: packd(SRC)})
                m.step(dec(mod, [0x62, 0xB2, 0x7D, 0x2B, 0x8B, 0xC8]))
                self.assertEqual([ (m.zmm[16] >> (32 * i)) & 0xFFFFFFFF for i in range(8)],
                                 [SRC[1], SRC[3], SRC[5], SRC[7], OLD[4], OLD[5], OLD[6], OLD[7]])
                # destination aliasing source
                m = machine(mod, k={2: 0xA5}, ymm={17: packd(SRC)})
                m.step(dec(mod, [0x62, 0xA2, 0x7D, 0x2A, 0x8B, 0xC9]))
                self.assertEqual(m.zmm[17], model(SRC, SRC, 0xA5, 0))
                m = machine(mod, k={5: 0x81}, ymm={25: packd(OLD), 8: packd(SRC)})
                m.step(dec(mod, [0x62, 0x12, 0x7D, 0xAD, 0x8B, 0xC1]))
                self.assertEqual(m.zmm[25], model(SRC, OLD, 0x81, 1))
if __name__ == "__main__": unittest.main()
