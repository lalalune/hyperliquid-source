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

def pack(vals, bits):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << bits) - 1)) << (bits * i)
    return out

BITS = 64
SRC1 = [0x0123456789ABCDEF, 0xFEDCBA9876543210]
SRC2 = [0x1111111122222222, 0x3333333344444444]

def model(s1, s2, mask, z):
    out = []
    for i in range(len(s1)):
        if mask >> i & 1: out.append(s2[i])
        elif z: out.append(0)
        else: out.append(s1[i])
    return pack(out, BITS)

class MaskedRegDestAbove15Vblendmpd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE2, 0xE5, 0x0A, 0x65, 0xCC], 17, ("x", 4), 3 | 2 << 5, 6), ([0x62, 0x22, 0xE5, 0x87, 0x65, 0xFC], 31, ("x", 20), 19 | 7 << 5 | 1 << 8, 6), ([0x62, 0xE2, 0xFD, 0x09, 0x65, 0xC0], 16, ("x", 0), 0 | 1 << 5, 6), ([0x62, 0xE2, 0xE5, 0x8A, 0x65, 0xCC], 17, ("x", 4), 3 | 2 << 5 | 1 << 8, 6), ([0x62, 0x82, 0x9D, 0x02, 0x65, 0xCF], 17, ("x", 31), 28 | 2 << 5, 6), ([0x62, 0x22, 0x85, 0x0B, 0x65, 0xC0], 24, ("x", 16), 15 | 3 << 5, 6), ([0x62, 0x42, 0xBD, 0x8D, 0x65, 0xC9], 25, ("x", 9), 8 | 5 << 5 | 1 << 8, 6), ([0x62, 0xA2, 0x85, 0x06, 0x65, 0xE1], 20, ("x", 17), 31 | 6 << 5, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vblendmpd", ("x", a), b, 16, cc, size))
                base = [0x62, 0xE2, 0xE5, 0x0A, 0x65, 0xCC]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (1, 0xEA), (2, 0x65), (2, 0xE1), (2, 0xE4), (2, 0xE6), (2, 0xE7), (3, 0x2A), (3, 0x4A), (3, 0x6A), (3, 0x1A), (3, 0x08), (4, 0x64), (4, 0x66), (4, 0xFF), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 1, 2, 3]:
                    m = machine(mod, k={2: mask}, xmm={17: (1 << 128) - 1, 3: pack(SRC1, BITS), 4: pack(SRC2, BITS)})
                    m.step(dec(mod, [0x62, 0xE2, 0xE5, 0x0A, 0x65, 0xCC]))
                    self.assertEqual(m.xmm[17], model(SRC1, SRC2, mask, 0), mask)
                    m = machine(mod, k={2: mask}, xmm={17: (1 << 128) - 1, 3: pack(SRC1, BITS), 4: pack(SRC2, BITS)})
                    m.step(dec(mod, [0x62, 0xE2, 0xE5, 0x8A, 0x65, 0xCC]))
                    self.assertEqual(m.xmm[17], model(SRC1, SRC2, mask, 1), mask)
                m = machine(mod, k={2: 1}, xmm={17: pack(SRC1, BITS), 4: pack(SRC2, BITS)})
                m.step(dec(mod, [0x62, 0xE2, 0xF5, 0x02, 0x65, 0xCC]))
                self.assertEqual(m.xmm[17], model(SRC1, SRC2, 1, 0))
                m = machine(mod, k={2: 2}, xmm={17: pack(SRC2, BITS), 3: pack(SRC1, BITS)})
                m.step(dec(mod, [0x62, 0xA2, 0xE5, 0x0A, 0x65, 0xC9]))
                self.assertEqual(m.xmm[17], model(SRC1, SRC2, 2, 0))
                m = machine(mod, k={5: 2}, xmm={25: (1 << 128) - 1, 8: pack(SRC1, BITS), 9: pack(SRC2, BITS)})
                m.step(dec(mod, [0x62, 0x42, 0xBD, 0x8D, 0x65, 0xC9]))
                self.assertEqual(m.xmm[25], model(SRC1, SRC2, 2, 1))
if __name__ == "__main__": unittest.main()
