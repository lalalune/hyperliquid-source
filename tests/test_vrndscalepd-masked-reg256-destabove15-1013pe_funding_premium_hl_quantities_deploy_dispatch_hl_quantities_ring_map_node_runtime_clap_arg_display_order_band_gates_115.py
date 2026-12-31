import math, struct, sys, unittest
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

def dbits(x): return struct.unpack("<Q", struct.pack("<d", x))[0]
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out

SRC = [dbits(2.5), dbits(-1.5), dbits(0.4), dbits(-0.4)]
SRC2 = [0x7FF0000000000000, 0xFFF0000000000000, 0x0000000000000000, 0x8000000000000000]
SRC3 = [0x7FF4000000000000, 0xFFF8000000000001, dbits(1e300), 0x0000000000000001]
OLD = [0x3FE0000000000000 + 0x0001010101010101 * i for i in range(4)]

def rnd_lane(bits, imm8):
    frac = imm8 >> 4
    mode = 0 if imm8 & 4 else imm8 & 3
    exp = (bits >> 52) & 0x7FF
    if exp == 0x7FF:
        return bits | (1 << 51) if bits & 0xFFFFFFFFFFFFF else bits
    if exp - 1023 >= 52 - frac:
        return bits
    val = struct.unpack("<d", struct.pack("<Q", bits))[0]
    scaled = val * float(1 << frac)
    if mode == 1: rounded = math.floor(scaled)
    elif mode == 2: rounded = math.ceil(scaled)
    elif mode == 3: rounded = int(scaled)
    else:
        fl = math.floor(scaled); diff = scaled - fl
        rounded = fl + 1 if diff > 0.5 or (diff == 0.5 and fl & 1) else fl
    if rounded == 0:
        return bits & (1 << 63)
    return dbits(rounded / float(1 << frac))

def model(src, old, mask, z, imm8):
    return pack([rnd_lane(src[i], imm8) if mask >> i & 1
                 else (0 if z else old[i]) for i in range(4)])

class MaskedReg256DestAbove15Vrndscalepd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE3, 0xFD, 0x29, 0x09, 0xC0, 0x01], 16, ("x", 0), 1 | 1 << 4, 7), ([0x62, 0x23, 0xFD, 0xAF, 0x09, 0xFC, 0x03], 31, ("x", 20), 7 | 1 << 3 | 3 << 4, 7), ([0x62, 0xA3, 0xFD, 0x2A, 0x09, 0xCA, 0x02], 17, ("x", 18), 2 | 2 << 4, 7), ([0x62, 0xE3, 0xFD, 0xAA, 0x09, 0xCC, 0x00], 17, ("x", 4), 2 | 1 << 3, 7), ([0x62, 0xE3, 0xFD, 0x2A, 0x09, 0xCC, 0x05], 17, ("x", 4), 2 | 5 << 4, 7), ([0x62, 0x83, 0xFD, 0x2A, 0x09, 0xCF, 0xF0], 17, ("x", 31), 2 | 0xF0 << 4, 7), ([0x62, 0x23, 0xFD, 0x2B, 0x09, 0xC0, 0x09], 24, ("x", 16), 3 | 9 << 4, 7), ([0x62, 0x43, 0xFD, 0xAD, 0x09, 0xC9, 0x0C], 25, ("x", 9), 5 | 1 << 3 | 12 << 4, 7), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vrndscalepd", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE3, 0xFD, 0x2A, 0x09, 0xCC, 0x00]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE2), (1, 0xE1), (1, 0xE0), (1, 0xE7), (1, 0xEB), (2, 0x7D), (2, 0xF5), (2, 0xFC), (2, 0xFE), (2, 0xFF), (2, 0xF9), (2, 0xED), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x22), (3, 0x28), (4, 0x26), (4, 0x08), (4, 0x00), (4, 0xFF), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for src in (SRC, SRC2, SRC3):
                    for imm8 in [0, 1, 2, 3, 4, 5, 8, 0x10, 0x21, 0xF2, 0xFF]:
                        for mask in [0xF, 0xA, 0x5]:
                            m = machine(mod, k={2: mask}, ymm={17: pack(OLD) | (0xFF << 256), 4: pack(src)})
                            m.step(dec(mod, [0x62, 0xE3, 0xFD, 0x2A, 0x09, 0xCC, imm8]))
                            self.assertEqual(m.zmm[17], model(src, OLD, mask, 0, imm8), (hex(mask), imm8))
                            self.assertEqual(m.xmm[17], model(src, OLD, mask, 0, imm8) & ((1 << 128) - 1))
                            m = machine(mod, k={2: mask}, ymm={17: pack(OLD) | (0xFF << 256), 4: pack(src)})
                            m.step(dec(mod, [0x62, 0xE3, 0xFD, 0xAA, 0x09, 0xCC, imm8]))
                            self.assertEqual(m.zmm[17], model(src, OLD, mask, 1, imm8), (hex(mask), imm8))
                def lanes(imm8, src=SRC):
                    m = machine(mod, k={2: 0xF}, ymm={17: pack(OLD), 4: pack(src)})
                    m.step(dec(mod, [0x62, 0xE3, 0xFD, 0x2A, 0x09, 0xCC, imm8]))
                    return [(m.zmm[17] >> (64 * i)) & 0xFFFFFFFFFFFFFFFF for i in range(4)]
                self.assertEqual(lanes(0), [dbits(2.0), dbits(-2.0), 0, 0x8000000000000000])
                self.assertEqual(lanes(1), [dbits(2.0), dbits(-2.0), 0, dbits(-1.0)])
                self.assertEqual(lanes(2), [dbits(3.0), dbits(-1.0), dbits(1.0), 0x8000000000000000])
                self.assertEqual(lanes(3), [dbits(2.0), dbits(-1.0), 0, 0x8000000000000000])
                self.assertEqual(lanes(4), lanes(0))
                self.assertEqual(lanes(0x10), [dbits(2.5), dbits(-1.5), dbits(0.5), dbits(-0.5)])
                self.assertEqual(lanes(0x21), [dbits(2.5), dbits(-1.5), dbits(0.25), dbits(-0.5)])
                self.assertEqual(lanes(0, SRC2), SRC2)
                self.assertEqual(lanes(0, SRC3)[0], 0x7FF4000000000000 | (1 << 51))
                self.assertEqual(lanes(0, SRC3)[2], dbits(1e300))
                m = machine(mod, k={2: 0xA}, ymm={17: pack(SRC)})
                m.step(dec(mod, [0x62, 0xA3, 0xFD, 0x2A, 0x09, 0xC9, 0x03]))
                self.assertEqual(m.zmm[17], model(SRC, SRC, 0xA, 0, 3))
                m = machine(mod, k={5: 0x9}, ymm={25: pack(OLD), 9: pack(SRC2)})
                m.step(dec(mod, [0x62, 0x43, 0xFD, 0xAD, 0x09, 0xC9, 0x0C]))
                self.assertEqual(m.zmm[25], model(SRC2, OLD, 0x9, 1, 12))
if __name__ == "__main__": unittest.main()
