import struct, sys, unittest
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

def machine(mod, k=None, xmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (xmm or {}).items(): m.xmm[i] = v
    for i, v in (k or {}).items(): m.k[i] = v
    return m

def pack32(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out

SRC = [0x00000000, 0x0000007F, 0x00000100, 0xFFFFFF80]
SRC2 = [0x000000FF, 0x12345678, 0x00000001, 0x80000000]
OLD = 0x112233445566778899AABBCCDDEEFF00

def model(src, old, mask, z):
    out = 0
    for i in range(4):
        if mask >> i & 1: lane = min(src[i] & 0xFFFFFFFF, 0xFF)
        elif z: lane = 0
        else: lane = (old >> (8 * i)) & 0xFF
        out |= lane << (8 * i)
    return out

class MaskedRegDestAbove15Vpmovusdb(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xB2, 0x7E, 0x0A, 0x11, 0xE1], 17, 4, 2),
                    ([0x62, 0x82, 0x7E, 0x8F, 0x11, 0xE7], 31, 20, 7 | 1 << 3),
                    ([0x62, 0xB2, 0x7E, 0x09, 0x11, 0xC0], 16, 0, 1),
                    ([0x62, 0xB2, 0x7E, 0x8A, 0x11, 0xE1], 17, 4, 2 | 1 << 3),
                    ([0x62, 0x22, 0x7E, 0x0A, 0x11, 0xF9], 17, 31, 2),
                    ([0x62, 0x82, 0x7E, 0x0B, 0x11, 0xC0], 24, 16, 3),
                    ([0x62, 0x12, 0x7E, 0x8D, 0x11, 0xC9], 25, 9, 5 | 1 << 3),
                    ([0x62, 0xA2, 0x7E, 0x0E, 0x11, 0xCC], 20, 17, 6),
                ]
                for raw, a, b, cc in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmovusdb", ("x", a), ("x", b), 16, cc, 6))
                base = [0x62, 0xB2, 0x7E, 0x0A, 0x11, 0xE1]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xB3), (1, 0xB1), (1, 0xB6), (1, 0xBA), (2, 0x7D), (2, 0x7F), (2, 0xFE), (2, 0x76), (2, 0x72), (3, 0x08), (3, 0x2A), (3, 0x4A), (3, 0x6A), (3, 0x1A), (3, 0x02), (4, 0x12), (4, 0x10), (5, 0x61), (5, 0x21), (5, 0xA1)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0xF3] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 1, 2, 5, 0xA, 0xF, 0xFF, 0xF0]:
                    m = machine(mod, k={2: mask}, xmm={17: OLD, 4: pack32(SRC)})
                    m.step(dec(mod, [0x62, 0xB2, 0x7E, 0x0A, 0x11, 0xE1]))
                    self.assertEqual(m.xmm[17], model(SRC, OLD, mask, 0), mask)
                    m = machine(mod, k={2: mask}, xmm={17: OLD, 4: pack32(SRC2)})
                    m.step(dec(mod, [0x62, 0xB2, 0x7E, 0x8A, 0x11, 0xE1]))
                    self.assertEqual(m.xmm[17], model(SRC2, OLD, mask, 1), mask)
                m = machine(mod, k={7: 0xD}, xmm={31: OLD, 20: pack32(SRC2)})
                m.step(dec(mod, [0x62, 0x82, 0x7E, 0x8F, 0x11, 0xE7]))
                self.assertEqual(m.xmm[31], model(SRC2, OLD, 0xD, 1))
                m = machine(mod, k={1: 0xF}, xmm={16: OLD, 0: pack32(SRC)})
                m.step(dec(mod, [0x62, 0xB2, 0x7E, 0x09, 0x11, 0xC0]))
                self.assertEqual(m.xmm[16], model(SRC, OLD, 0xF, 0))
                m = machine(mod, k={2: 0x6}, xmm={17: pack32(SRC)})
                m.step(dec(mod, [0x62, 0xA2, 0x7E, 0x0A, 0x11, 0xC9]))
                self.assertEqual(m.xmm[17], model(SRC, pack32(SRC), 0x6, 0))
if __name__ == "__main__": unittest.main()
