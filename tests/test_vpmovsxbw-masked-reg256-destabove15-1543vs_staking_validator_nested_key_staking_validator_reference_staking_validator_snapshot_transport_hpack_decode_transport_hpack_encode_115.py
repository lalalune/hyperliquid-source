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

def packw(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
def packb(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out

SRC = [0x80, 0xFF, 0x7F, 0x00, 0x01, 0xFE, 0x55, 0xAA, 0x12, 0x9A, 0x40, 0xC0, 0x7E, 0x81, 0x33, 0xCC]
OLD = [0x1111, 0x2222, 0x3333, 0x4444, 0x5555, 0x6666, 0x7777, 0x8888, 0x9999, 0xAAAA, 0xBBBB, 0xCCCC, 0xDDDD, 0xEEEE, 0xF0F0, 0x0F0F]
def model(src, old, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1:
            val = src[lane] - (1 << 8) if src[lane] & 0x80 else src[lane]
            out.append(val & 0xFFFF)
        elif z: out.append(0)
        else: out.append(old[lane])
    return packw(out)

class MaskedReg256DestAbove15Vpmovsxbw(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE2, 0x7D, 0x2A, 0x20, 0xCD], 17, ("x", 5), 2, 6), ([0x62, 0xE2, 0x7D, 0xAA, 0x20, 0xCD], 17, ("x", 5), 10, 6), ([0x62, 0x22, 0x7D, 0xAF, 0x20, 0xFC], 31, ("x", 20), 15, 6), ([0x62, 0xE2, 0x7D, 0x29, 0x20, 0xC0], 16, ("x", 0), 1, 6), ([0x62, 0x82, 0x7D, 0x2A, 0x20, 0xCF], 17, ("x", 31), 2, 6), ([0x62, 0x22, 0x7D, 0x2B, 0x20, 0xC0], 24, ("x", 16), 3, 6), ([0x62, 0x42, 0x7D, 0xAD, 0x20, 0xC9], 25, ("x", 9), 13, 6), ([0x62, 0xA2, 0x7D, 0x2E, 0x20, 0xE1], 20, ("x", 17), 6, 6), ([0x62, 0xA2, 0x7D, 0x2A, 0x20, 0xC9], 17, ("x", 17), 2, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpmovsxbw", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE2, 0x7D, 0x2A, 0x20, 0xCD]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (1, 0xE0), (1, 0xE6), (1, 0xEA), (2, 0xFD), (2, 0x75), (2, 0x7C), (2, 0x7E), (2, 0x7F), (2, 0x79), (3, 0x28), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x22), (4, 0x21), (4, 0x22), (4, 0x23), (4, 0x00), (4, 0xFF), (5, 0x4D), (5, 0x0D), (5, 0x8D)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFF, 0xAAAA, 0x5555, 0x9999, 0x6666, 0x00FF, 0xFF00, 0x1FFFF, 0xFFFFFFFF]:
                    m = machine(mod, k={2: mask}, ymm={17: packw(OLD) | (0xFF << 256), 5: packb(SRC)})
                    m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x2A, 0x20, 0xCD]))
                    self.assertEqual(m.zmm[17], model(SRC, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(SRC, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, ymm={17: packw(OLD) | (0xFF << 256), 5: packb(SRC)})
                    m.step(dec(mod, [0x62, 0xE2, 0x7D, 0xAA, 0x20, 0xCD]))
                    self.assertEqual(m.zmm[17], model(SRC, OLD, mask, 1), hex(mask))
                alias_old = [(packb(SRC) >> (16 * i)) & 0xFFFF for i in range(8)] + [0] * 8
                m = machine(mod, k={2: 0xAAAA}, ymm={17: packb(SRC)})
                m.step(dec(mod, [0x62, 0xA2, 0x7D, 0x2A, 0x20, 0xC9]))
                self.assertEqual(m.zmm[17], model(SRC, alias_old, 0xAAAA, 0))
                m = machine(mod, k={5: 0x3C3C}, ymm={25: packw(OLD), 9: packb(SRC)})
                m.step(dec(mod, [0x62, 0x42, 0x7D, 0xAD, 0x20, 0xC9]))
                self.assertEqual(m.zmm[25], model(SRC, OLD, 0x3C3C, 1))
if __name__ == "__main__": unittest.main()
