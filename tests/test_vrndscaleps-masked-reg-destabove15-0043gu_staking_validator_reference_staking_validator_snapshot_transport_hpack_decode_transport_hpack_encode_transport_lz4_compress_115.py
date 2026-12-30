import struct, sys, unittest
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

def machine(mod, k=None, xmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (xmm or {}).items(): m.xmm[i] = v
    for i, v in (k or {}).items(): m.k[i] = v
    return m

def packf(vals):
    out = 0
    for i, v in enumerate(vals):
        out |= struct.unpack("<I", struct.pack("<f", v))[0] << (32 * i)
    return out

def packbits(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out

SRC = [1.234567, 2.5, -0.4, -1.5]
OLD = [10.5, 20.5, 30.5, 40.5]
ROUNDED = [1.0, 2.0, -0.0, -2.0]

class MaskedRegDestAbove15Vrndscaleps(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE3, 0x7D, 0x0A, 0x08, 0xCC, 0x2A], 17, ("x", 4), 0x2A | 2 << 8, 7),
                    ([0x62, 0x23, 0x7D, 0x8F, 0x08, 0xFC, 0x05], 31, ("x", 20), 5 | 7 << 8 | 1 << 11, 7),
                    ([0x62, 0xE3, 0x7D, 0x09, 0x08, 0xC0, 0x00], 16, ("x", 0), 1 << 8, 7),
                    ([0x62, 0xE3, 0x7D, 0x8A, 0x08, 0xCC, 0xFF], 17, ("x", 4), 0xFF | 2 << 8 | 1 << 11, 7),
                    ([0x62, 0x83, 0x7D, 0x0A, 0x08, 0xCF, 0x03], 17, ("x", 31), 3 | 2 << 8, 7),
                    ([0x62, 0x23, 0x7D, 0x0B, 0x08, 0xC0, 0x0E], 24, ("x", 16), 0x0E | 3 << 8, 7),
                    ([0x62, 0x43, 0x7D, 0x8D, 0x08, 0xC9, 0x10], 25, ("x", 9), 0x10 | 5 << 8 | 1 << 11, 7),
                    ([0x62, 0xA3, 0x7D, 0x0E, 0x08, 0xE1, 0x01], 20, ("x", 17), 1 | 6 << 8, 7),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vrndscaleps", ("x", a), b, 16, cc, size))
                base = [0x62, 0xE3, 0x7D, 0x0A, 0x08, 0xCC, 0x2A]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE2), (1, 0xE1), (1, 0xEA),
                                 (2, 0xFD), (2, 0x75), (2, 0x7C), (2, 0x7E), (2, 0x79),
                                 (3, 0x2A), (3, 0x4A), (3, 0x6A), (3, 0x1A), (3, 0x02), (3, 0x08),
                                 (4, 0x09), (4, 0x07), (4, 0xFF),
                                 (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in range(16):
                    exp = packf([ROUNDED[i] if mask >> i & 1 else OLD[i] for i in range(4)])
                    m = machine(mod, k={2: mask}, xmm={17: packf(OLD), 4: packf(SRC)})
                    m.step(dec(mod, [0x62, 0xE3, 0x7D, 0x0A, 0x08, 0xCC, 0x00]))
                    self.assertEqual(m.xmm[17], exp, mask)
                    expz = packf([ROUNDED[i] if mask >> i & 1 else 0.0 for i in range(4)])
                    m = machine(mod, k={2: mask}, xmm={17: packf(OLD), 4: packf(SRC)})
                    m.step(dec(mod, [0x62, 0xE3, 0x7D, 0x8A, 0x08, 0xCC, 0x00]))
                    self.assertEqual(m.xmm[17], expz, mask)
                for imm, exp in [(1, [1.0, 2.0, -1.0, -2.0]), (2, [2.0, 3.0, -0.0, -1.0]),
                                 (3, [1.0, 2.0, -0.0, -1.0]), (4, ROUNDED), (9, [1.0, 2.0, -1.0, -2.0]),
                                 (0x10, [1.0, 2.5, -0.5, -1.5]), (0x20, [1.25, 2.5, -0.5, -1.5])]:
                    m = machine(mod, k={2: 0xF}, xmm={17: packf(OLD), 4: packf(SRC)})
                    m.step(dec(mod, [0x62, 0xE3, 0x7D, 0x0A, 0x08, 0xCC, imm]))
                    self.assertEqual(m.xmm[17], packf(exp), imm)
                m = machine(mod, k={2: 0xF}, xmm={17: packf(OLD),
                    4: packbits([0x7F800001, 0x7F800000, 0xFF800000, 0x7FC00000])})
                m.step(dec(mod, [0x62, 0xE3, 0x7D, 0x0A, 0x08, 0xCC, 0x00]))
                self.assertEqual(m.xmm[17], packbits([0x7FC00001, 0x7F800000, 0xFF800000, 0x7FC00000]))
                m = machine(mod, k={2: 0xA}, xmm={17: packf(SRC)})
                m.step(dec(mod, [0x62, 0xA3, 0x7D, 0x0A, 0x08, 0xC9, 0x00]))
                self.assertEqual(m.xmm[17], packf([SRC[0], ROUNDED[1], SRC[2], ROUNDED[3]]))
                m = machine(mod, k={5: 0x9}, xmm={25: packf(OLD), 9: packf(SRC)})
                m.step(dec(mod, [0x62, 0x43, 0x7D, 0x8D, 0x08, 0xC9, 0x10]))
                self.assertEqual(m.xmm[25], packf([1.0, 0.0, 0.0, -1.5]))
if __name__ == "__main__": unittest.main()
