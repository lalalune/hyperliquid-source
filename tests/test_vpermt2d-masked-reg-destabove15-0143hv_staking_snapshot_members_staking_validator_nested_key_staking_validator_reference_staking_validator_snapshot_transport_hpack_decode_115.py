import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
MODULES = [staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115]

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

BITS = 32
TABLE1 = [0xA0000000 + i for i in range(8)]
TABLE2 = [0xB0000000 + i for i in range(8)]
INDEX = [0, 8, 7, 15, 0xFFFFFFF9, 3, 11, 0x1234567E]

def model(t1, idx, t2, mask, z):
    out = []
    for i in range(8):
        if mask >> i & 1:
            j = idx[i] & 0xF
            out.append((t2 if j >> 3 else t1)[j & 7])
        elif z: out.append(0)
        else: out.append(t1[i])
    return pack(out, BITS)

class MaskedRegDestAbove15Vpermt2d(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE2, 0x65, 0x2A, 0x7E, 0xCC], 17, ("x", 4), 3 | 2 << 5, 6), ([0x62, 0x22, 0x65, 0xA7, 0x7E, 0xFC], 31, ("x", 20), 19 | 7 << 5 | 1 << 8, 6), ([0x62, 0xE2, 0x7D, 0x29, 0x7E, 0xC0], 16, ("x", 0), 0 | 1 << 5, 6), ([0x62, 0xE2, 0x65, 0xAA, 0x7E, 0xCC], 17, ("x", 4), 3 | 2 << 5 | 1 << 8, 6), ([0x62, 0x82, 0x1D, 0x22, 0x7E, 0xCF], 17, ("x", 31), 28 | 2 << 5, 6), ([0x62, 0x22, 0x05, 0x2B, 0x7E, 0xC0], 24, ("x", 16), 15 | 3 << 5, 6), ([0x62, 0x42, 0x3D, 0xAD, 0x7E, 0xC9], 25, ("x", 9), 8 | 5 << 5 | 1 << 8, 6), ([0x62, 0xA2, 0x05, 0x26, 0x7E, 0xE1], 20, ("x", 17), 31 | 6 << 5, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpermt2d", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE2, 0x65, 0x2A, 0x7E, 0xCC]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (1, 0xEA), (2, 0xE5), (2, 0x61), (2, 0x64), (2, 0x66), (2, 0x67), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x28), (4, 0x7D), (4, 0x7F), (4, 0xFF), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0x3C, 0x96]:
                    m = machine(mod, k={2: mask}, xmm={17: pack(TABLE1, BITS) | (0xFF << 256), 3: pack(INDEX, BITS), 4: pack(TABLE2, BITS)})
                    m.step(dec(mod, [0x62, 0xE2, 0x65, 0x2A, 0x7E, 0xCC]))
                    self.assertEqual(m.xmm[17], model(TABLE1, INDEX, TABLE2, mask, 0), mask)
                    m = machine(mod, k={2: mask}, xmm={17: pack(TABLE1, BITS), 3: pack(INDEX, BITS), 4: pack(TABLE2, BITS)})
                    m.step(dec(mod, [0x62, 0xE2, 0x65, 0xAA, 0x7E, 0xCC]))
                    self.assertEqual(m.xmm[17], model(TABLE1, INDEX, TABLE2, mask, 1), mask)
                m = machine(mod, k={2: 0xAA}, xmm={17: pack(INDEX, BITS), 4: pack(TABLE2, BITS)})
                m.step(dec(mod, [0x62, 0xE2, 0x75, 0x22, 0x7E, 0xCC]))
                self.assertEqual(m.xmm[17], model(INDEX, INDEX, TABLE2, 0xAA, 0))
                m = machine(mod, k={2: 0x55}, xmm={17: pack(TABLE2, BITS), 3: pack(INDEX, BITS)})
                m.step(dec(mod, [0x62, 0xA2, 0x65, 0x2A, 0x7E, 0xC9]))
                self.assertEqual(m.xmm[17], model(TABLE2, INDEX, TABLE2, 0x55, 0))
                m = machine(mod, k={2: 0xFF}, xmm={17: pack(TABLE1, BITS), 4: pack(TABLE2, BITS)})
                m.step(dec(mod, [0x62, 0xE2, 0x5D, 0x2A, 0x7E, 0xCC]))
                self.assertEqual(m.xmm[17], model(TABLE1, TABLE2, TABLE2, 0xFF, 0))
                m = machine(mod, k={5: 0xA5}, xmm={25: pack(TABLE1, BITS), 8: pack(INDEX, BITS), 9: pack(TABLE2, BITS)})
                m.step(dec(mod, [0x62, 0x42, 0x3D, 0xAD, 0x7E, 0xC9]))
                self.assertEqual(m.xmm[25], model(TABLE1, INDEX, TABLE2, 0xA5, 1))
if __name__ == "__main__": unittest.main()
