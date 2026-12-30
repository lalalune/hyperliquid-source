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

def packb(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out

CTRL = [0, 1, 7, 8, 56, 57, 63, 64, 255, 0xC7, 4, 20, 36, 52, 13, 29, 2, 3, 5, 6, 9, 15, 31, 62, 0, 63, 8, 16, 24, 32, 40, 48]
DATA_Q = [0x0123456789ABCDEF, 0xFEDCBA9876543210, 0x8001800280048008, 0xDEADBEEFCAFEBABE]
DATA = sum(q << (64 * i) for i, q in enumerate(DATA_Q))
OLD = [(i * 37 + 11) & 0xFF for i in range(32)]
def model(ctrl, data, old, mask, z):
    out = []
    for i in range(4):
        qword = (data >> (64 * i)) & 0xFFFFFFFFFFFFFFFF
        for j in range(8):
            at = 8 * i + j
            if mask >> at & 1:
                shift = ctrl[at] & 0x3F
                rotated = ((qword >> shift) | ((qword << (64 - shift)) & 0xFFFFFFFFFFFFFFFF)) if shift else qword
                out.append(rotated & 0xFF)
            elif z: out.append(0)
            else: out.append(old[at])
    return packb(out)

class MaskedReg256DestAbove15Vpmultishiftqb(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE2, 0xE5, 0x2A, 0x83, 0xCC], 17, ("x", 4), 3 | 2 << 5, 6), ([0x62, 0x22, 0xE5, 0xA7, 0x83, 0xFC], 31, ("x", 20), 19 | 7 << 5 | 1 << 8, 6), ([0x62, 0xE2, 0xFD, 0x29, 0x83, 0xC0], 16, ("x", 0), 0 | 1 << 5, 6), ([0x62, 0xE2, 0xE5, 0xAA, 0x83, 0xCC], 17, ("x", 4), 3 | 2 << 5 | 1 << 8, 6), ([0x62, 0x82, 0x9D, 0x22, 0x83, 0xCF], 17, ("x", 31), 28 | 2 << 5, 6), ([0x62, 0x22, 0x85, 0x2B, 0x83, 0xC0], 24, ("x", 16), 15 | 3 << 5, 6), ([0x62, 0x42, 0xBD, 0xAD, 0x83, 0xC9], 25, ("x", 9), 8 | 5 << 5 | 1 << 8, 6), ([0x62, 0xA2, 0x85, 0x26, 0x83, 0xE1], 20, ("x", 17), 31 | 6 << 5, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpmultishiftqb", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE2, 0xE5, 0x2A, 0x83, 0xCC]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (1, 0xE0), (1, 0xE6), (1, 0xEA), (2, 0x65), (2, 0xE1), (2, 0xE4), (2, 0xE6), (2, 0xE7), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x28), (4, 0xFF), (4, 0x00), (4, 0x82), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFFFFFF, 0xAAAAAAAA, 0x55555555, 0x80000001, 0x0F0F0F0F, 0xF0F0F0F0, 0x12345678, 0xBEEF1234, 0xFFFF0000, 0x0000FFFF]:
                    m = machine(mod, k={2: mask}, ymm={17: packb(OLD) | (0xFF << 256), 3: packb(CTRL), 4: DATA})
                    m.step(dec(mod, [0x62, 0xE2, 0xE5, 0x2A, 0x83, 0xCC]))
                    self.assertEqual(m.zmm[17], model(CTRL, DATA, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(CTRL, DATA, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, ymm={17: packb(OLD) | (0xFF << 256), 3: packb(CTRL), 4: DATA})
                    m.step(dec(mod, [0x62, 0xE2, 0xE5, 0xAA, 0x83, 0xCC]))
                    self.assertEqual(m.zmm[17], model(CTRL, DATA, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xFFFFFFFF}, ymm={17: packb(OLD), 3: packb(CTRL), 4: DATA})
                m.step(dec(mod, [0x62, 0xE2, 0xE5, 0x2A, 0x83, 0xCC]))
                self.assertEqual(m.zmm[17] & 0xFF, 0xEF)
                self.assertEqual((m.zmm[17] >> 8) & 0xFF, 0xF7)
                self.assertEqual((m.zmm[17] >> 56) & 0xFF, 0xEF)
                self.assertEqual((m.zmm[17] >> 64) & 0xFF, 0x21)
                # destination aliasing control source
                m = machine(mod, k={2: 0xAAAAAAAA}, ymm={17: packb(CTRL), 4: DATA})
                m.step(dec(mod, [0x62, 0xE2, 0xF5, 0x22, 0x83, 0xCC]))
                self.assertEqual(m.zmm[17], model(CTRL, DATA, CTRL, 0xAAAAAAAA, 0))
                # destination aliasing data source
                m = machine(mod, k={2: 0x55555555}, ymm={17: DATA, 3: packb(CTRL)})
                m.step(dec(mod, [0x62, 0xA2, 0xE5, 0x2A, 0x83, 0xC9]))
                self.assertEqual(m.zmm[17], model(CTRL, DATA, [(DATA >> (8 * i)) & 0xFF for i in range(32)], 0x55555555, 0))
                m = machine(mod, k={5: 0x80000001}, ymm={25: packb(OLD), 8: packb(CTRL), 9: DATA})
                m.step(dec(mod, [0x62, 0x42, 0xBD, 0xAD, 0x83, 0xC9]))
                self.assertEqual(m.zmm[25], model(CTRL, DATA, OLD, 0x80000001, 1))
if __name__ == "__main__": unittest.main()
