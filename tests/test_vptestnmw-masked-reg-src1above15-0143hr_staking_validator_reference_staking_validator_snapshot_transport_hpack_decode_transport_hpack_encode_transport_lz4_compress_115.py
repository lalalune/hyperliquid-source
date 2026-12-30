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

BITS = 16
SRC1 = [0x0000, 0xFFFF, 0x0F0F, 0x00FF, 0x8000, 0x0001, 0xAAAA, 0x5555, 0x1234, 0x0000, 0xFF00, 0x0FF0, 0xF0F0, 0x3333, 0xCCCC, 0x0002]
SRC2 = [0xFFFF, 0xFFFF, 0x00FF, 0xFF00, 0x7FFF, 0x0001, 0x5555, 0x5555, 0x0000, 0x0000, 0x00FF, 0xF00F, 0x0F0F, 0x3333, 0x3333, 0x0001]

def model(s1, s2, mask):
    out = 0
    for i in range(len(s1)):
        if mask >> i & 1 and not (s1[i] & s2[i]):
            out |= 1 << i
    return out

class MaskedRegSrc1Above15Vptestnmw(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xF2, 0xF6, 0x22, 0x26, 0xCC], 1, ("y", 4), 17 | 2 << 5, 6), ([0x62, 0x92, 0x86, 0x27, 0x26, 0xFF], 7, ("y", 31), 31 | 7 << 5, 6), ([0x62, 0xF2, 0xFE, 0x21, 0x26, 0xC0], 0, ("y", 0), 16 | 1 << 5, 6), ([0x62, 0xB2, 0xDE, 0x25, 0x26, 0xD9], 3, ("y", 17), 20 | 5 << 5, 6), ([0x62, 0x92, 0xFE, 0x23, 0x26, 0xEF], 5, ("y", 31), 16 | 3 << 5, 6), ([0x62, 0xF2, 0x86, 0x26, 0x26, 0xE0], 4, ("y", 0), 31 | 6 << 5, 6), ([0x62, 0xD2, 0xEE, 0x24, 0x26, 0xD1], 2, ("y", 9), 18 | 4 << 5, 6), ([0x62, 0x92, 0xBE, 0x21, 0x26, 0xF0], 6, ("y", 24), 24 | 1 << 5, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vptestnmw", ("k", a), b, 32, cc, size))
                base = [0x62, 0xF2, 0xF6, 0x22, 0x26, 0xCC]
                bad = []
                for idx, val in [(1, 0x72), (1, 0xE2), (1, 0xF1), (1, 0xF3), (1, 0xFA), (1, 0xF6), (2, 0x76), (2, 0xF2), (2, 0xF5), (2, 0xF4), (2, 0xF7), (3, 0xA2), (3, 0x02), (3, 0x62), (3, 0x32), (3, 0x2A), (3, 0x20), (4, 0x25), (4, 0x27), (4, 0xFF), (5, 0x8C), (5, 0x4C), (5, 0x0C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFF, 0xAAAA, 0x5555, 0x1234, 0x8001, 0x0F0F, 0xF0F0]:
                    m = machine(mod, k={1: 0xFFFF, 2: mask}, xmm={17: pack(SRC1, BITS), 4: pack(SRC2, BITS)})
                    m.step(dec(mod, [0x62, 0xF2, 0xF6, 0x22, 0x26, 0xCC]))
                    self.assertEqual(m.k[1], model(SRC1, SRC2, mask), mask)
                m = machine(mod, k={2: 0xBEEF}, xmm={17: pack(SRC1, BITS), 4: pack(SRC2, BITS)})
                m.step(dec(mod, [0x62, 0xF2, 0xF6, 0x22, 0x26, 0xD4]))
                self.assertEqual(m.k[2], model(SRC1, SRC2, 0xBEEF))
                m = machine(mod, k={7: 0xFFFF}, xmm={31: pack(SRC1, BITS)})
                m.step(dec(mod, [0x62, 0x92, 0x86, 0x27, 0x26, 0xFF]))
                self.assertEqual(m.k[7], model(SRC1, SRC1, 0xFFFF))
                m = machine(mod, k={5: 0x5A5A}, xmm={20: pack(SRC1, BITS), 17: pack(SRC2, BITS)})
                m.step(dec(mod, [0x62, 0xB2, 0xDE, 0x25, 0x26, 0xD9]))
                self.assertEqual(m.k[3], model(SRC1, SRC2, 0x5A5A))
if __name__ == "__main__": unittest.main()
