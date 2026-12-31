import math, struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import hl_quantities_deploy_dispatch_115  # noqa: E402
import hl_quantities_ring_map_115  # noqa: E402
import hl_storage_owned_home_path_115  # noqa: E402
import node_runtime_clap_arg_display_115  # noqa: E402
import order_band_gates_115  # noqa: E402
MODULES = [hl_quantities_deploy_dispatch_115, hl_quantities_ring_map_115, hl_storage_owned_home_path_115, node_runtime_clap_arg_display_115, order_band_gates_115]

class FakeMemory:
    def __init__(self): self.mem = {}
    def write(self, addr, count, value):
        for i in range(count): self.mem[addr + i] = (value >> (8 * i)) & 0xFF
    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0) for i in range(count)), "little")

def dec(mod, raw):
    data = bytes(raw).ljust(16, bytes([0x90]))
    return mod.decode(lambda va, n: data[va:va + n], 0)

def machine(mod, k=None, zmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (zmm or {}).items():
        m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    return m

def fbits(x): return struct.unpack("<I", struct.pack("<f", x))[0]
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out

SRC = [fbits(1.0), fbits(4.0), fbits(0.25), fbits(2.0),
       0x00000000, 0x80000000, 0x7F800000, fbits(-1.0),
       0xFF800000, 0x7FC00000, 0x7F800001, 0x00000001,
       fbits(16.0), fbits(100.0), fbits(0.5), fbits(3.0)]
OLD = [0x3F000000 + 0x00010101 * i for i in range(16)]

def sqrt_lane(bits):
    sign, exp, frac = bits >> 31, (bits >> 23) & 0xFF, bits & 0x7FFFFF
    if exp == 0xFF and frac: return bits | 0x00400000
    if sign and (exp or frac): return 0xFFC00000
    if exp == 0xFF: return 0x7F800000
    if exp == 0 and frac == 0: return sign << 31
    val = struct.unpack("<f", struct.pack("<I", bits))[0]
    return fbits(math.sqrt(val))

def model(src, old, mask, z):
    return pack([sqrt_lane(src[i]) if mask >> i & 1
                 else (0 if z else old[i]) for i in range(16)])

class MaskedReg512DestAbove15Vsqrtps(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE1, 0x7C, 0x49, 0x51, 0xC2], 16, ("x", 2), 1, 6), ([0x62, 0x01, 0x7C, 0xCF, 0x51, 0xFE], 31, ("x", 30), 7 | 1 << 3, 6), ([0x62, 0xE1, 0x7C, 0x4A, 0x51, 0xCC], 17, ("x", 4), 2, 6), ([0x62, 0xE1, 0x7C, 0xCA, 0x51, 0xCC], 17, ("x", 4), 2 | 1 << 3, 6), ([0x62, 0x81, 0x7C, 0x4A, 0x51, 0xCF], 17, ("x", 31), 2, 6), ([0x62, 0x21, 0x7C, 0x4B, 0x51, 0xC0], 24, ("x", 16), 3, 6), ([0x62, 0x41, 0x7C, 0xCD, 0x51, 0xC9], 25, ("x", 9), 5 | 1 << 3, 6), ([0x62, 0xA1, 0x7C, 0x4E, 0x51, 0xE1], 20, ("x", 17), 6, 6), ([0x62, 0xA1, 0x7C, 0x4A, 0x51, 0xC9], 17, ("x", 17), 2, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vsqrtps", ("x", a), b, 64, cc, size))
                base = [0x62, 0xE1, 0x7C, 0x4A, 0x51, 0xCC]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE3), (1, 0xE2), (1, 0xE0), (1, 0xE5), (1, 0xE9), (2, 0xFC), (2, 0x74), (2, 0x7D), (2, 0x7E), (2, 0x7F), (2, 0x78), (3, 0x0A), (3, 0x2A), (3, 0x6A), (3, 0x5A), (3, 0x42), (3, 0x48), (4, 0xFF), (4, 0x00), (4, 0x50), (4, 0x52), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFF, 0xAAAA, 0x5555, 0x8001, 0x0FF0, 0xF0F0, 0x3C3C, 0x1FFFF]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 4: pack(SRC)})
                    m.step(dec(mod, [0x62, 0xE1, 0x7C, 0x4A, 0x51, 0xCC]))
                    self.assertEqual(m.zmm[17], model(SRC, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(SRC, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 4: pack(SRC)})
                    m.step(dec(mod, [0x62, 0xE1, 0x7C, 0xCA, 0x51, 0xCC]))
                    self.assertEqual(m.zmm[17], model(SRC, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xFFFF}, zmm={17: pack(OLD), 4: pack(SRC)})
                m.step(dec(mod, [0x62, 0xE1, 0x7C, 0x4A, 0x51, 0xCC]))
                lanes = [(m.zmm[17] >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
                self.assertEqual(lanes[0], fbits(1.0))
                self.assertEqual(lanes[1], fbits(2.0))
                self.assertEqual(lanes[2], fbits(0.5))
                self.assertEqual(lanes[4], 0)
                self.assertEqual(lanes[5], 0x80000000)
                self.assertEqual(lanes[6], 0x7F800000)
                self.assertEqual(lanes[7], 0xFFC00000)
                self.assertEqual(lanes[8], 0xFFC00000)
                self.assertEqual(lanes[9], 0x7FC00000)
                self.assertEqual(lanes[10], 0x7FC00001)
                # destination aliasing src: src read before write
                m = machine(mod, k={2: 0xAAAA}, zmm={17: pack(SRC)})
                m.step(dec(mod, [0x62, 0xA1, 0x7C, 0x4A, 0x51, 0xC9]))
                self.assertEqual(m.zmm[17], model(SRC, SRC, 0xAAAA, 0))
                m = machine(mod, k={5: 0x8001}, zmm={25: pack(OLD), 9: pack(SRC)})
                m.step(dec(mod, [0x62, 0x41, 0x7C, 0xCD, 0x51, 0xC9]))
                self.assertEqual(m.zmm[25], model(SRC, OLD, 0x8001, 1))
if __name__ == "__main__": unittest.main()
