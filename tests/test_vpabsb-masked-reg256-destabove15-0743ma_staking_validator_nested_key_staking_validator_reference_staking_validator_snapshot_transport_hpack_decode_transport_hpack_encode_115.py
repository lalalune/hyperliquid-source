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

def packb(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out

SRC = [0, 1, 127, 128, 129, 255, 254, 64, 192, 0x80, 0xFF, 0x7F, 2, 0xFE, 100, 156] + list(range(16, 32))
OLD = [0x40 + i for i in range(32)]
def model(src, old, mask, z):
    out = []
    for i in range(32):
        if mask >> i & 1:
            b = src[i]; out.append((-b) & 0xFF if b & 0x80 else b)
        elif z: out.append(0)
        else: out.append(old[i])
    return packb(out)

class MaskedReg256DestAbove15Vpabsb(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE2, 0x7D, 0x2A, 0x1C, 0xCC], 17, ("x", 4), 2, 6), ([0x62, 0x22, 0x7D, 0xAF, 0x1C, 0xFC], 31, ("x", 20), 7 | 1 << 3, 6), ([0x62, 0xE2, 0x7D, 0x29, 0x1C, 0xC0], 16, ("x", 0), 1, 6), ([0x62, 0xE2, 0x7D, 0xAA, 0x1C, 0xCC], 17, ("x", 4), 2 | 1 << 3, 6), ([0x62, 0x82, 0x7D, 0x2A, 0x1C, 0xCF], 17, ("x", 31), 2, 6), ([0x62, 0x22, 0x7D, 0x2B, 0x1C, 0xC0], 24, ("x", 16), 3, 6), ([0x62, 0x42, 0x7D, 0xAD, 0x1C, 0xC9], 25, ("x", 9), 5 | 1 << 3, 6), ([0x62, 0xA2, 0x7D, 0x2E, 0x1C, 0xE1], 20, ("x", 17), 6, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpabsb", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE2, 0x7D, 0x2A, 0x1C, 0xCC]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (1, 0xE0), (1, 0xE6), (1, 0xEA), (2, 0xFD), (2, 0x75), (2, 0x7C), (2, 0x7E), (2, 0x7F), (2, 0x6D), (2, 0x5D), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x22), (3, 0x28), (4, 0xFF), (4, 0x00), (4, 0x1B), (4, 0x1D), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFFFFFF, 0xAAAAAAAA, 0x55555555, 0x80000001, 0x0000FFFF, 0xFFFF0000, 0x0F0F0F0F, 0x12345678]:
                    m = machine(mod, k={2: mask}, ymm={17: packb(OLD) | (0xFF << 256), 4: packb(SRC)})
                    m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x2A, 0x1C, 0xCC]))
                    self.assertEqual(m.zmm[17], model(SRC, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(SRC, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, ymm={17: packb(OLD) | (0xFF << 256), 4: packb(SRC)})
                    m.step(dec(mod, [0x62, 0xE2, 0x7D, 0xAA, 0x1C, 0xCC]))
                    self.assertEqual(m.zmm[17], model(SRC, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xFFFFFFFF}, ymm={17: packb(OLD), 4: packb(SRC)})
                m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x2A, 0x1C, 0xCC]))
                self.assertEqual(m.zmm[17] & 0xFF, 0)
                self.assertEqual((m.zmm[17] >> 16) & 0xFF, 127)
                self.assertEqual((m.zmm[17] >> 24) & 0xFF, 0x80)
                self.assertEqual((m.zmm[17] >> 32) & 0xFF, 127)
                self.assertEqual((m.zmm[17] >> 40) & 0xFF, 1)
                # destination aliasing src: src read before write
                m = machine(mod, k={2: 0xAAAAAAAA}, ymm={17: packb(SRC)})
                m.step(dec(mod, [0x62, 0xA2, 0x7D, 0x2A, 0x1C, 0xC9]))
                self.assertEqual(m.zmm[17], model(SRC, SRC, 0xAAAAAAAA, 0))
                m = machine(mod, k={5: 0x80000001}, ymm={25: packb(OLD), 9: packb(SRC)})
                m.step(dec(mod, [0x62, 0x42, 0x7D, 0xAD, 0x1C, 0xC9]))
                self.assertEqual(m.zmm[25], model(SRC, OLD, 0x80000001, 1))
if __name__ == "__main__": unittest.main()
