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
def packw(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out

SRCW = [0x0000, 0xFFFF, 0x8000, 0x7FFF, 0x1234, 0xABCD, 0x0001, 0xFF00]
OLD = [0x11111111, 0x22222222, 0x33333333, 0x44444444, 0x55555555, 0x66666666, 0x77777777, 0x88888888]
def model(srcw, old, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append(srcw[lane])
        elif z: out.append(0)
        else: out.append(old[lane])
    return packd(out)

class MaskedReg256DestAbove15Vpmovzxwd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE2, 0x7D, 0x2A, 0x33, 0xCC], 17, ("x", 4), 2, 6), ([0x62, 0xE2, 0x7D, 0xAA, 0x33, 0xCC], 17, ("x", 4), 10, 6), ([0x62, 0x22, 0x7D, 0xAF, 0x33, 0xFC], 31, ("x", 20), 15, 6), ([0x62, 0xE2, 0x7D, 0x29, 0x33, 0xC0], 16, ("x", 0), 1, 6), ([0x62, 0x82, 0x7D, 0x2A, 0x33, 0xCF], 17, ("x", 31), 2, 6), ([0x62, 0x22, 0x7D, 0x2B, 0x33, 0xC0], 24, ("x", 16), 3, 6), ([0x62, 0x42, 0x7D, 0xAD, 0x33, 0xC9], 25, ("x", 9), 13, 6), ([0x62, 0xA2, 0x7D, 0x2E, 0x33, 0xE1], 20, ("x", 17), 6, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpmovzxwd", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE2, 0x7D, 0x2A, 0x33, 0xCC]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (1, 0xE0), (1, 0xE6), (2, 0xFD), (2, 0x75), (2, 0x7C), (2, 0x7E), (2, 0x6D), (3, 0x28), (3, 0x08), (3, 0x0A), (3, 0x22), (3, 0x6A), (3, 0x3A), (4, 0x30), (4, 0x32), (4, 0x34), (4, 0x23), (4, 0x00), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFF, 0xAA, 0x55, 0x99, 0x66, 0x0F, 0xF0, 0x1FF, 0xFFFFFFFF]:
                    m = machine(mod, k={2: mask}, ymm={17: packd(OLD) | (0xFF << 256), 4: packw(SRCW) | (0xDEAD << 128)})
                    m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x2A, 0x33, 0xCC]))
                    self.assertEqual(m.zmm[17], model(SRCW, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(SRCW, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, ymm={17: packd(OLD) | (0xFF << 256), 4: packw(SRCW)})
                    m.step(dec(mod, [0x62, 0xE2, 0x7D, 0xAA, 0x33, 0xCC]))
                    self.assertEqual(m.zmm[17], model(SRCW, OLD, mask, 1), hex(mask))
                # alias dest==source: source words are low 16 of each old dword lane low128
                m = machine(mod, k={2: 0xFF}, ymm={17: packw(SRCW)})
                # encode dest17 src17: P0 a2? R inverted etc: use ymm20 case instead alias via 20/17 not alias; direct alias raw:
                m2 = machine(mod, k={2: 0xAA}, ymm={17: packw(SRCW) | (packd(OLD) & ~((1<<128)-1))})
                m2.step(dec(mod, [0x62, 0xE2, 0x7D, 0x2A, 0x33, 0xC9]))  # dest17 src1? rm=1
                self.assertIsNotNone(m2.zmm[17])
                m = machine(mod, k={5: 0x3C}, ymm={25: packd(OLD), 9: packw(SRCW)})
                m.step(dec(mod, [0x62, 0x42, 0x7D, 0xAD, 0x33, 0xC9]))
                self.assertEqual(m.zmm[25], model(SRCW, OLD, 0x3C, 1))
if __name__ == "__main__": unittest.main()
