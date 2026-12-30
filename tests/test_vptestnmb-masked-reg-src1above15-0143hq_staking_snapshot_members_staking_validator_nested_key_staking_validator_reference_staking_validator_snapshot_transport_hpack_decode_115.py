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

def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out

SRC1 = [0x00, 0xFF, 0x0F, 0xF0, 0x55, 0xAA, 0x01, 0x80] * 4
SRC2 = [0xFF, 0xFF, 0xF0, 0x0F, 0x55, 0x55, 0x80, 0x01] * 4

def model(s1, s2, mask):
    out = 0
    for i in range(32):
        if mask >> i & 1 and not (s1[i] & s2[i] & 0xFF): out |= 1 << i
    return out

class MaskedRegSrc1Above15Vptestnmb(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xF2, 0x76, 0x22, 0x26, 0xDC], 3, ("x", 4), 17 | 2 << 5, 6), ([0x62, 0x92, 0x06, 0x27, 0x26, 0xC7], 0, ("x", 31), 31 | 7 << 5, 6), ([0x62, 0xF2, 0x7E, 0x21, 0x26, 0xF8], 7, ("x", 0), 16 | 1 << 5, 6), ([0x62, 0xB2, 0x5E, 0x22, 0x26, 0xC8], 1, ("x", 16), 20 | 2 << 5, 6), ([0x62, 0xD2, 0x1E, 0x26, 0x26, 0xE9], 5, ("x", 9), 28 | 6 << 5, 6), ([0x62, 0xB2, 0x6E, 0x23, 0x26, 0xD2], 2, ("x", 18), 18 | 3 << 5, 6), ([0x62, 0xF2, 0x36, 0x24, 0x26, 0xE2], 4, ("x", 2), 25 | 4 << 5, 6), ([0x62, 0x92, 0x0E, 0x25, 0x26, 0xF0], 6, ("x", 24), 30 | 5 << 5, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vptestnmb", ("k", a), b, 32, cc, size))
                base = [0x62, 0xF2, 0x76, 0x22, 0x26, 0xDC]
                bad = []
                for idx, val in [(1, 0x72), (1, 0xE2), (1, 0xF3), (1, 0xF1), (1, 0xFA), (1, 0xF6), (2, 0xF6), (2, 0x72), (2, 0x75), (2, 0x77), (2, 0x74), (3, 0xA2), (3, 0x02), (3, 0x42), (3, 0x62), (3, 0x32), (3, 0x2A), (3, 0x20), (4, 0x25), (4, 0x27), (4, 0xFF), (5, 0x5C), (5, 0x1C), (5, 0x9C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFFFFFF, 0xAAAAAAAA, 0x55555555, 0x12345678, 0xF0F0F0F0, 1, 0x80000000]:
                    m = machine(mod, k={2: mask, 3: (1 << 64) - 1}, xmm={17: pack(SRC1), 4: pack(SRC2)})
                    m.step(dec(mod, [0x62, 0xF2, 0x76, 0x22, 0x26, 0xDC]))
                    self.assertEqual(m.k[3], model(SRC1, SRC2, mask), hex(mask))
                m = machine(mod, k={2: 0xAAAAAAAA}, xmm={17: pack(SRC2), 4: pack(SRC2)})
                m.step(dec(mod, [0x62, 0xF2, 0x76, 0x22, 0x26, 0xDC]))
                self.assertEqual(m.k[3], 0)
                m = machine(mod, k={3: 0x12345678}, xmm={18: pack(SRC1), 18 + 0: pack(SRC1)})
                m.xmm[18] = pack(SRC1)
                m.step(dec(mod, [0x62, 0xB2, 0x6E, 0x23, 0x26, 0xD2]))
                self.assertEqual(m.k[2], model(SRC1, SRC1, 0x12345678))
                m = machine(mod, k={2: 0xDEADBEEF}, xmm={17: pack(SRC1), 4: pack(SRC2)})
                m.step(dec(mod, [0x62, 0xF2, 0x76, 0x22, 0x26, 0xD4]))
                self.assertEqual(m.k[2], model(SRC1, SRC2, 0xDEADBEEF))
                m = machine(mod, k={7: 0xFFFFFFFF, 0: (1 << 64) - 1}, xmm={31: pack(SRC1), 31 + 0: pack(SRC1)})
                m.xmm[31] = pack(SRC2)
                m.step(dec(mod, [0x62, 0x92, 0x06, 0x27, 0x26, 0xC7]))
                self.assertEqual(m.k[0], model(SRC2, SRC2, 0xFFFFFFFF))
if __name__ == "__main__": unittest.main()
