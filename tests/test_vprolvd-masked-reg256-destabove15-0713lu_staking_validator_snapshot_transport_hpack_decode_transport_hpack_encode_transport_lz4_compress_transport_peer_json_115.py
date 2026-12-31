import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
import transport_hpack_encode_115  # noqa: E402
import transport_lz4_compress_115  # noqa: E402
import transport_peer_json_115  # noqa: E402
MODULES = [staking_validator_snapshot115, transport_hpack_decode_115, transport_hpack_encode_115, transport_lz4_compress_115, transport_peer_json_115]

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

# src1 dwords to rotate, src2 count dwords (low 5 bits used),
# old destination dwords for merging.
# Lane 0: count 0 (unchanged). Lane 1: count 1. Lane 2: count 31.
# Lane 3: count 32+5 (high bits ignored -> 5). Lane 4: count
# 0xFFFFFFFF (low5=31). Lane 5: count 16. Lane 6: count 7.
# Lane 7: count 0xFFFFFFE0 (low5=0, unchanged).
SRC1 = [0x80000001, 0x12345678, 0xDEADBEEF, 0x00000001, 0xFFFFFFFF, 0xA5A5A5A5, 0x13579BDF, 0x2468ACE0]
SRC2 = [0, 1, 31, 37, 0xFFFFFFFF, 16, 7, 0xFFFFFFE0]
OLD = [0, 0x7FFFFFFF, 0x80000000, 1000, 0xFFFFFFFF, 0x11111111, 123456789, 0xF0F0F0F0]
def rol(v, c):
    c &= 31
    return (((v << c) | (v >> (32 - c))) & 0xFFFFFFFF) if c else (v & 0xFFFFFFFF)
def model(src1, src2, old, mask, z):
    out = []
    for i in range(8):
        if mask >> i & 1: out.append(rol(src1[i], src2[i]))
        elif z: out.append(0)
        else: out.append(old[i] & 0xFFFFFFFF)
    return packd(out)

class MaskedReg256DestAbove15Vprolvd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE2, 0x65, 0x2A, 0x15, 0xCC], 17, ("x", 4), 3 | 2 << 5, 6), ([0x62, 0x22, 0x65, 0xA7, 0x15, 0xFC], 31, ("x", 20), 19 | 7 << 5 | 1 << 8, 6), ([0x62, 0xE2, 0x7D, 0x29, 0x15, 0xC0], 16, ("x", 0), 0 | 1 << 5, 6), ([0x62, 0xE2, 0x65, 0xAA, 0x15, 0xCC], 17, ("x", 4), 3 | 2 << 5 | 1 << 8, 6), ([0x62, 0x82, 0x1D, 0x22, 0x15, 0xCF], 17, ("x", 31), 28 | 2 << 5, 6), ([0x62, 0x22, 0x05, 0x2B, 0x15, 0xC0], 24, ("x", 16), 15 | 3 << 5, 6), ([0x62, 0x42, 0x3D, 0xAD, 0x15, 0xC9], 25, ("x", 9), 8 | 5 << 5 | 1 << 8, 6), ([0x62, 0xA2, 0x05, 0x26, 0x15, 0xE1], 20, ("x", 17), 31 | 6 << 5, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vprolvd", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE2, 0x65, 0x2A, 0x15, 0xCC]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (1, 0xE0), (1, 0xE6), (1, 0xEA), (2, 0xE5), (2, 0x61), (2, 0x64), (2, 0x66), (2, 0x67), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x28), (4, 0xFF), (4, 0x00), (4, 0x14), (4, 0x4F), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C, 0xC3, 0x96, 0x18]:
                    m = machine(mod, k={2: mask}, ymm={17: packd(OLD) | (0xFF << 256), 3: packd(SRC1), 4: packd(SRC2)})
                    m.step(dec(mod, [0x62, 0xE2, 0x65, 0x2A, 0x15, 0xCC]))
                    self.assertEqual(m.zmm[17], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, ymm={17: packd(OLD) | (0xFF << 256), 3: packd(SRC1), 4: packd(SRC2)})
                    m.step(dec(mod, [0x62, 0xE2, 0x65, 0xAA, 0x15, 0xCC]))
                    self.assertEqual(m.zmm[17], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xFF}, ymm={17: packd(OLD), 3: packd(SRC1), 4: packd(SRC2)})
                m.step(dec(mod, [0x62, 0xE2, 0x65, 0x2A, 0x15, 0xCC]))
                # count 0 leaves src1 unchanged
                self.assertEqual(m.zmm[17] & 0xFFFFFFFF, 0x80000001)
                # rotate left by 1
                self.assertEqual((m.zmm[17] >> 32) & 0xFFFFFFFF, 0x2468ACF0)
                # rotate left by 31
                self.assertEqual((m.zmm[17] >> 64) & 0xFFFFFFFF, rol(0xDEADBEEF, 31))
                # count 37: high bits ignored, rotate by 5
                self.assertEqual((m.zmm[17] >> 96) & 0xFFFFFFFF, 0x20)
                # destination aliasing src1 (old dest dwords are src1)
                m = machine(mod, k={2: 0xAA}, ymm={17: packd(SRC1), 4: packd(SRC2)})
                m.step(dec(mod, [0x62, 0xE2, 0x75, 0x22, 0x15, 0xCC]))
                self.assertEqual(m.zmm[17], model(SRC1, SRC2, SRC1, 0xAA, 0))
                # destination aliasing src2 (counts are old dest)
                m = machine(mod, k={2: 0x55}, ymm={17: packd(SRC2), 3: packd(SRC1)})
                m.step(dec(mod, [0x62, 0xA2, 0x65, 0x2A, 0x15, 0xC9]))
                self.assertEqual(m.zmm[17], model(SRC1, SRC2, SRC2, 0x55, 0))
                m = machine(mod, k={5: 0x81}, ymm={25: packd(OLD), 8: packd(SRC1), 9: packd(SRC2)})
                m.step(dec(mod, [0x62, 0x42, 0x3D, 0xAD, 0x15, 0xC9]))
                self.assertEqual(m.zmm[25], model(SRC1, SRC2, OLD, 0x81, 1))
if __name__ == "__main__": unittest.main()
