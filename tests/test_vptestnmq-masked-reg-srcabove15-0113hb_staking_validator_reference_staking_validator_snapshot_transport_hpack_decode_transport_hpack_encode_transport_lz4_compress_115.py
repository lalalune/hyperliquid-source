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

def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out

SRC1 = [0xFFFFFFFFFFFFFFFF, 0x0F0F0F0F0F0F0F0F]
SRC2 = [0x0000000000000001, 0xF0F0F0F0F0F0F0F0]

def model(s1, s2, mask):
    out = 0
    for i in range(2):
        if mask >> i & 1 and not (s1[i] & s2[i]): out |= 1 << i
    return out

class MaskedRegSrcAbove15Vptestnmq(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xF2, 0xF6, 0x03, 0x27, 0xD4], 2, ("x", 4), 17 | 3 << 5, 6),
                    ([0x62, 0xB2, 0x86, 0x06, 0x27, 0xFC], 7, ("x", 20), 31 | 6 << 5, 6),
                    ([0x62, 0xF2, 0xFE, 0x01, 0x27, 0xC8], 1, ("x", 0), 16 | 1 << 5, 6),
                    ([0x62, 0x92, 0x9E, 0x07, 0x27, 0xC7], 0, ("x", 31), 28 | 7 << 5, 6),
                    ([0x62, 0xB2, 0xBE, 0x02, 0x27, 0xE8], 5, ("x", 16), 24 | 2 << 5, 6),
                    ([0x62, 0xD2, 0xE6, 0x05, 0x27, 0xD9], 3, ("x", 9), 19 | 5 << 5, 6),
                    ([0x62, 0xB2, 0xF6, 0x02, 0x27, 0xD1], 2, ("x", 17), 17 | 2 << 5, 6),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vptestnmq", ("k", a), b, 16, cc, size))
                base = [0x62, 0xF2, 0xF6, 0x03, 0x27, 0xD4]
                bad = []
                for idx, val in [(1, 0x72), (1, 0xE2), (1, 0xF3), (1, 0xF6), (1, 0xF0),
                                 (2, 0x75), (2, 0xF4), (2, 0xF5), (2, 0xF7), (2, 0xF1),
                                 (3, 0x83), (3, 0x23), (3, 0x43), (3, 0x63), (3, 0x13), (3, 0x0B), (3, 0x00),
                                 (4, 0x26), (4, 0x28), (4, 0xFF),
                                 (5, 0x94), (5, 0x14), (5, 0x54)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in range(4):
                    m = machine(mod, k={2: 0xFF, 3: mask}, xmm={17: pack(SRC1), 4: pack(SRC2)})
                    m.step(dec(mod, [0x62, 0xF2, 0xF6, 0x03, 0x27, 0xD4]))
                    self.assertEqual(m.k[2], model(SRC1, SRC2, mask), mask)
                m = machine(mod, k={3: 0xFC}, xmm={17: pack(SRC1), 4: pack(SRC2)})
                m.step(dec(mod, [0x62, 0xF2, 0xF6, 0x03, 0x27, 0xD4]))
                self.assertEqual(m.k[2], 0)
                m = machine(mod, k={3: 0xFF}, xmm={17: pack(SRC1), 4: pack([0, 5])})
                m.step(dec(mod, [0x62, 0xF2, 0xF6, 0x03, 0x27, 0xD4]))
                self.assertEqual(m.k[2], model(SRC1, [0, 5], 0xFF))
                m = machine(mod, k={2: 0x1}, xmm={17: pack(SRC1)})
                m.step(dec(mod, [0x62, 0xB2, 0xF6, 0x02, 0x27, 0xD1]))
                self.assertEqual(m.k[2], model(SRC1, SRC1, 0x1))
                m = machine(mod, k={6: 0x3}, xmm={31: pack(SRC2), 20: pack(SRC1)})
                m.step(dec(mod, [0x62, 0xB2, 0x86, 0x06, 0x27, 0xFC]))
                self.assertEqual(m.k[7], model(SRC2, SRC1, 0x3))
                m = machine(mod, k={7: 0x2}, xmm={28: pack(SRC1), 31: pack(SRC2)})
                m.step(dec(mod, [0x62, 0x92, 0x9E, 0x07, 0x27, 0xC7]))
                self.assertEqual(m.k[0], model(SRC1, SRC2, 0x2))
if __name__ == "__main__": unittest.main()
