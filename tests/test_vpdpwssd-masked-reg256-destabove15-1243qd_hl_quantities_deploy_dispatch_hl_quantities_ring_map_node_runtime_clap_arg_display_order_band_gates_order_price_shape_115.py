import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import hl_quantities_deploy_dispatch_115  # noqa: E402
import hl_quantities_ring_map_115  # noqa: E402
import node_runtime_clap_arg_display_115  # noqa: E402
import order_band_gates_115  # noqa: E402
import order_price_shape_115  # noqa: E402
MODULES = [hl_quantities_deploy_dispatch_115, hl_quantities_ring_map_115, node_runtime_clap_arg_display_115, order_band_gates_115, order_price_shape_115]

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

def packd(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out

S1 = [0x8000, 0x8000, 0x7FFF, 0x0001, 0xFFFF, 0xFFFF, 0x0000, 0x1234, 0xABCD, 0x00FF, 0xFF00, 0x5555, 0xAAAA, 0x1357, 0x2468, 0x8001]
S2 = [0x8000, 0x7FFF, 0x7FFF, 0xFFFF, 0xFFFF, 0x0002, 0x7FFF, 0x4321, 0xDCBA, 0xFF00, 0x00FF, 0xAAAA, 0x5555, 0x7531, 0x8642, 0x7FFE]
OLD = [0x00000000, 0xFFFFFFFF, 0x7FFFFFFF, 0x80000000, 0x12345678, 0xDEADBEEF, 0x00000001, 0xFFFFFFFE]
def s16(v):
    return v - 0x10000 if v & 0x8000 else v
def model(s1, s2, old, mask, z):
    out = []
    for i in range(8):
        if mask >> i & 1:
            acc = old[i] + s16(s1[2*i]) * s16(s2[2*i]) + s16(s1[2*i+1]) * s16(s2[2*i+1])
            out.append(acc & 0xFFFFFFFF)
        elif z: out.append(0)
        else: out.append(old[i])
    return packd(out)

class MaskedReg256DestAbove15Vpdpwssd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE2, 0x65, 0x2A, 0x52, 0xCC], 17, ("x", 4), 50, 6), ([0x62, 0xE2, 0x65, 0xAA, 0x52, 0xCC], 17, ("x", 4), 58, 6), ([0x62, 0x22, 0x5D, 0xA7, 0x52, 0xFC], 31, ("x", 20), 335, 6), ([0x62, 0xE2, 0x7D, 0x29, 0x52, 0xC0], 16, ("x", 0), 1, 6), ([0x62, 0x82, 0x65, 0x2A, 0x52, 0xCF], 17, ("x", 31), 50, 6), ([0x62, 0x22, 0x7D, 0x23, 0x52, 0xC0], 24, ("x", 16), 259, 6), ([0x62, 0x42, 0x35, 0xAD, 0x52, 0xC9], 25, ("x", 9), 157, 6), ([0x62, 0xA2, 0x75, 0x26, 0x52, 0xE1], 20, ("x", 17), 278, 6), ([0x62, 0xA2, 0x75, 0x26, 0x52, 0xC9], 17, ("x", 17), 278, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpdpwssd", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE2, 0x65, 0x2A, 0x52, 0xCC]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (1, 0xE0), (1, 0xE6), (2, 0xE5), (2, 0x61), (2, 0x64), (2, 0x66), (2, 0x67), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x28), (4, 0x00), (4, 0xFF), (4, 0x53), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0x34, 0xF0, 0x0F, 0x1FF]:
                    m = machine(mod, k={2: mask}, ymm={17: packd(OLD) | (0xFF << 256), 3: packw(S1), 4: packw(S2)})
                    m.step(dec(mod, [0x62, 0xE2, 0x65, 0x2A, 0x52, 0xCC]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, ymm={17: packd(OLD) | (0xFF << 256), 3: packw(S1), 4: packw(S2)})
                    m.step(dec(mod, [0x62, 0xE2, 0x65, 0xAA, 0x52, 0xCC]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={6: 0xA5}, ymm={17: packw(S1)})
                m.step(dec(mod, [0x62, 0xA2, 0x75, 0x26, 0x52, 0xC9]))
                old_alias = [(packw(S1) >> (32 * i)) & 0xFFFFFFFF for i in range(8)]
                self.assertEqual(m.zmm[17], model(S1, S1, old_alias, 0xA5, 0))
                m = machine(mod, k={5: 0xC3}, ymm={25: packd(OLD), 9: packw(S2)})
                m.step(dec(mod, [0x62, 0x42, 0x35, 0xAD, 0x52, 0xC9]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xC3, 1))
if __name__ == "__main__": unittest.main()
