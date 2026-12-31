import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import funding_premium115  # noqa: E402
import hl_quantities_deploy_dispatch_115  # noqa: E402
import hl_quantities_ring_map_115  # noqa: E402
import node_runtime_clap_arg_display_115  # noqa: E402
import order_band_gates_115  # noqa: E402
MODULES = [funding_premium115, hl_quantities_deploy_dispatch_115, hl_quantities_ring_map_115, node_runtime_clap_arg_display_115, order_band_gates_115]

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

S1 = [0x0000, 0x0001, 0x8000, 0xFFFF, 0x0005, 0x1234, 0x8000, 0xFF00, 0x00FF, 0x7FFF, 0x8001, 0x0003, 0xFFFF, 0x0000, 0x4000, 0xABCD]
S2 = [0x0000, 0x0001, 0x8001, 0xFFFF, 0x0006, 0x1234, 0x7FFF, 0x00FF, 0x0100, 0x7FFF, 0x8000, 0x0004, 0x0001, 0x0001, 0x4001, 0xABCC]
OLD = [0xFFFF, 0x0001, 0x8000, 0x1234, 0xABCD, 0x0000, 0x7FFF, 0xFF00, 0x00FF, 0x8001, 0x0003, 0x4000, 0x0005, 0xFFFE, 0x0100, 0x5555]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1:
            out.append(s1[lane] - s2[lane] if s1[lane] > s2[lane] else 0)
        elif z: out.append(0)
        else: out.append(old[lane])
    return packw(out)

class MaskedReg256DestAbove15Vpsubusw(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE1, 0x55, 0x2A, 0xD9, 0xCC], 17, ("x", 4), 82, 6), ([0x62, 0xE1, 0x55, 0xAA, 0xD9, 0xCC], 17, ("x", 4), 90, 6), ([0x62, 0x21, 0x5D, 0xA7, 0xD9, 0xFC], 31, ("x", 20), 335, 6), ([0x62, 0xE1, 0x7D, 0x29, 0xD9, 0xC0], 16, ("x", 0), 1, 6), ([0x62, 0x81, 0x55, 0x2A, 0xD9, 0xCF], 17, ("x", 31), 82, 6), ([0x62, 0x21, 0x7D, 0x23, 0xD9, 0xC0], 24, ("x", 16), 259, 6), ([0x62, 0x41, 0x35, 0xAD, 0xD9, 0xC9], 25, ("x", 9), 157, 6), ([0x62, 0xC1, 0x35, 0x2D, 0xD9, 0xE1], 20, ("x", 9), 149, 6), ([0x62, 0xA1, 0x75, 0x22, 0xD9, 0xC9], 17, ("x", 17), 274, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpsubusw", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE1, 0x55, 0x2A, 0xD9, 0xCC]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE0), (1, 0xE3), (1, 0xE5), (1, 0xE9), (2, 0xD5), (2, 0x51), (2, 0x54), (2, 0x56), (2, 0x57), (3, 0x3A), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x28), (4, 0xD8), (4, 0x00), (4, 0xFF), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFF, 0xAAAA, 0x5555, 0x8001, 0x0FF0, 0x1234, 0xF00F, 0x1FFFF, 0xFFFFFFFF]:
                    m = machine(mod, k={2: mask}, ymm={17: packw(OLD) | (0xFF << 256), 5: packw(S1), 4: packw(S2)})
                    m.step(dec(mod, [0x62, 0xE1, 0x55, 0x2A, 0xD9, 0xCC]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, ymm={17: packw(OLD) | (0xFF << 256), 5: packw(S1), 4: packw(S2)})
                    m.step(dec(mod, [0x62, 0xE1, 0x55, 0xAA, 0xD9, 0xCC]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1), hex(mask))
                for s2 in ([0xFFFF] * 16, [0] * 16, S1):
                    m = machine(mod, k={2: 0xFFFF}, ymm={17: packw(OLD), 5: packw(S1), 4: packw(s2)})
                    m.step(dec(mod, [0x62, 0xE1, 0x55, 0x2A, 0xD9, 0xCC]))
                    self.assertEqual(m.zmm[17], model(S1, s2, OLD, 0xFFFF, 0), s2)
                m = machine(mod, k={2: 0xAAAA}, ymm={17: packw(S1)})
                m.step(dec(mod, [0x62, 0xA1, 0x75, 0x22, 0xD9, 0xC9]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xAAAA, 0))
                m = machine(mod, k={5: 0xF0F0}, ymm={25: packw(OLD), 9: packw(S2)})
                m.step(dec(mod, [0x62, 0x41, 0x35, 0xAD, 0xD9, 0xC9]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xF0F0, 1))
if __name__ == "__main__": unittest.main()
