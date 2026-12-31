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

def packd(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out

SRC = [0x11111111, 0x22222222, 0x33333333, 0x44444444, 0x55555555, 0x66666666, 0x77777777, 0x88888888]
OLD = [0xAAAAAAAA, 0xBBBBBBBB, 0xCCCCCCCC, 0xDDDDDDDD, 0xEEEEEEEE, 0xFFFFFFFF, 0x99999999, 0x00000000]
def model(src, imm, old, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1:
            out.append(src[(lane & ~3) | (imm >> (2 * (lane & 3)) & 3)])
        elif z: out.append(0)
        else: out.append(old[lane])
    return packd(out)

class MaskedReg256DestAbove15Vpshufd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE1, 0x7D, 0x2A, 0x70, 0xCD, 0x1B], 17, ("x", 5), 434, 7), ([0x62, 0xE1, 0x7D, 0xAA, 0x70, 0xCD, 0x1B], 17, ("x", 5), 442, 7), ([0x62, 0x21, 0x7D, 0xAF, 0x70, 0xFC, 0xE4], 31, ("x", 20), 3663, 7), ([0x62, 0xE1, 0x7D, 0x29, 0x70, 0xC0, 0x00], 16, ("x", 0), 1, 7), ([0x62, 0x81, 0x7D, 0x2A, 0x70, 0xCF, 0xFF], 17, ("x", 31), 4082, 7), ([0x62, 0x21, 0x7D, 0x2B, 0x70, 0xC0, 0x39], 24, ("x", 16), 915, 7), ([0x62, 0x41, 0x7D, 0xAD, 0x70, 0xC9, 0x6C], 25, ("x", 9), 1741, 7), ([0x62, 0xA1, 0x7D, 0x2E, 0x70, 0xE1, 0x93], 20, ("x", 17), 2358, 7), ([0x62, 0xA1, 0x7D, 0x2A, 0x70, 0xC9, 0x1B], 17, ("x", 17), 434, 7), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpshufd", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE1, 0x7D, 0x2A, 0x70, 0xCD, 0x1B]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE0), (1, 0xE5), (1, 0xE9), (2, 0xFD), (2, 0x7C), (2, 0x7E), (2, 0x75), (2, 0x6D), (2, 0x3D), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x22), (3, 0x28), (4, 0x71), (4, 0x6F), (4, 0x00), (5, 0x8D), (5, 0x4D), (5, 0x0D)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFF, 0xAA, 0x55, 0x99, 0x66, 0x0F, 0xF0, 0x1FF, 0xFFFFFFFF]:
                    m = machine(mod, k={2: mask}, ymm={17: packd(OLD) | (0xFF << 256), 5: packd(SRC)})
                    m.step(dec(mod, [0x62, 0xE1, 0x7D, 0x2A, 0x70, 0xCD, 0x1B]))
                    self.assertEqual(m.zmm[17], model(SRC, 0x1B, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(SRC, 0x1B, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, ymm={17: packd(OLD) | (0xFF << 256), 5: packd(SRC)})
                    m.step(dec(mod, [0x62, 0xE1, 0x7D, 0xAA, 0x70, 0xCD, 0x1B]))
                    self.assertEqual(m.zmm[17], model(SRC, 0x1B, OLD, mask, 1), hex(mask))
                for imm in [0x00, 0xE4, 0xFF, 0x39, 0x6C, 0x93]:
                    raw = [0x62, 0xE1, 0x7D, 0x2A, 0x70, 0xCD, imm]
                    m = machine(mod, k={2: 0xFF}, ymm={17: packd(OLD), 5: packd(SRC)})
                    m.step(dec(mod, raw))
                    self.assertEqual(m.zmm[17], model(SRC, imm, OLD, 0xFF, 0), hex(imm))
                m = machine(mod, k={2: 0xAA}, ymm={17: packd(SRC)})
                m.step(dec(mod, [0x62, 0xA1, 0x7D, 0x2A, 0x70, 0xC9, 0x1B]))
                self.assertEqual(m.zmm[17], model(SRC, 0x1B, SRC, 0xAA, 0))
                m = machine(mod, k={5: 0x3C}, ymm={25: packd(OLD), 9: packd(SRC)})
                m.step(dec(mod, [0x62, 0x41, 0x7D, 0xAD, 0x70, 0xC9, 0x6C]))
                self.assertEqual(m.zmm[25], model(SRC, 0x6C, OLD, 0x3C, 1))
if __name__ == "__main__": unittest.main()
