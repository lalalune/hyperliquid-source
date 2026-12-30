import struct, sys, unittest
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
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out

SRC = [(-5) & 0xFFFFFFFFFFFFFFFF, 0x8000000000000000]
OLD = [0xA000000000000001, 0xA000000000000002]

def model(src, old, mask, z):
    out = []
    for i in range(2):
        if mask >> i & 1:
            lane = src[i] & 0xFFFFFFFFFFFFFFFF
            out.append((-lane) & 0xFFFFFFFFFFFFFFFF if lane >> 63 else lane)
        elif z: out.append(0)
        else: out.append(old[i] & 0xFFFFFFFFFFFFFFFF)
    return pack(out)

class MaskedRegDestAbove15Vpabsq(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0xFD, 0x0A, 0x1F, 0xCC], 17, ("x", 4), 2 << 5, 6),
                    ([0x62, 0x22, 0xFD, 0x8F, 0x1F, 0xFC], 31, ("x", 20), 7 << 5 | 1 << 8, 6),
                    ([0x62, 0xE2, 0xFD, 0x09, 0x1F, 0xC0], 16, ("x", 0), 1 << 5, 6),
                    ([0x62, 0xE2, 0xFD, 0x8A, 0x1F, 0xCC], 17, ("x", 4), 2 << 5 | 1 << 8, 6),
                    ([0x62, 0x82, 0xFD, 0x0A, 0x1F, 0xCF], 17, ("x", 31), 2 << 5, 6),
                    ([0x62, 0x22, 0xFD, 0x0B, 0x1F, 0xC0], 24, ("x", 16), 3 << 5, 6),
                    ([0x62, 0x42, 0xFD, 0x8D, 0x1F, 0xC9], 25, ("x", 9), 5 << 5 | 1 << 8, 6),
                    ([0x62, 0xA2, 0xFD, 0x0E, 0x1F, 0xE1], 20, ("x", 17), 6 << 5, 6),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpabsq", ("x", a), b, 16, cc, size))
                base = [0x62, 0xE2, 0xFD, 0x0A, 0x1F, 0xCC]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (1, 0xEA),
                                 (2, 0x7D), (2, 0xF5), (2, 0xFC), (2, 0xFE), (2, 0xF9),
                                 (3, 0x2A), (3, 0x4A), (3, 0x6A), (3, 0x1A), (3, 0x02), (3, 0x08),
                                 (4, 0x1E), (4, 0x1C), (4, 0xFF),
                                 (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in range(4):
                    m = machine(mod, k={2: mask}, xmm={17: pack(OLD), 4: pack(SRC)})
                    m.step(dec(mod, [0x62, 0xE2, 0xFD, 0x0A, 0x1F, 0xCC]))
                    self.assertEqual(m.xmm[17], model(SRC, OLD, mask, 0), mask)
                    m = machine(mod, k={2: mask}, xmm={17: pack(OLD), 4: pack(SRC)})
                    m.step(dec(mod, [0x62, 0xE2, 0xFD, 0x8A, 0x1F, 0xCC]))
                    self.assertEqual(m.xmm[17], model(SRC, OLD, mask, 1), mask)
                pos = [7, 0]
                m = machine(mod, k={2: 0x3}, xmm={17: pack(OLD), 4: pack(pos)})
                m.step(dec(mod, [0x62, 0xE2, 0xFD, 0x0A, 0x1F, 0xCC]))
                self.assertEqual(m.xmm[17], model(pos, OLD, 0x3, 0))
                m = machine(mod, k={2: 0x1}, xmm={17: pack(SRC)})
                m.step(dec(mod, [0x62, 0xA2, 0xFD, 0x0A, 0x1F, 0xC9]))
                self.assertEqual(m.xmm[17], model(SRC, SRC, 0x1, 0))
                m = machine(mod, k={5: 0x2}, xmm={25: pack(OLD), 9: pack(SRC)})
                m.step(dec(mod, [0x62, 0x42, 0xFD, 0x8D, 0x1F, 0xC9]))
                self.assertEqual(m.xmm[25], model(SRC, OLD, 0x2, 1))
if __name__ == "__main__": unittest.main()
