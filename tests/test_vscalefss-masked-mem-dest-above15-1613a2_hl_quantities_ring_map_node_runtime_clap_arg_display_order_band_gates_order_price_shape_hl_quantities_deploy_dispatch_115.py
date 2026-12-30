import math, struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import hl_quantities_ring_map_115  # noqa: E402
import node_runtime_clap_arg_display_115  # noqa: E402
import order_band_gates_115  # noqa: E402
import order_price_shape_115  # noqa: E402
import hl_quantities_deploy_dispatch_115  # noqa: E402
MODULES = [hl_quantities_ring_map_115, node_runtime_clap_arg_display_115, order_band_gates_115, order_price_shape_115, hl_quantities_deploy_dispatch_115]

class FakeMemory:
    def __init__(self): self.mem = {}
    def write(self, addr, count, value):
        for i in range(count): self.mem[addr + i] = (value >> (8 * i)) & 0xFF
    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0) for i in range(count)), "little")

def dec(mod, raw):
    data = bytes(raw).ljust(16, bytes([0x90]))
    return mod.decode(lambda va, n: data[va:va + n], 0)

def machine(mod, zmm=None, k=None, mem=None, regs=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.k = [0] * 8; m.zmm = [0] * 32
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (regs or {}).items(): m.regs[i] = v
    for i, v in (zmm or {}).items(): m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    for addr, (count, value) in (mem or {}).items(): m.memory.write(addr, count, value)
    return m

def scale(a, b):
    ae = a >> 23 & 0xFF; am = a & 0x7FFFFF; be = b >> 23 & 0xFF; bm = b & 0x7FFFFF
    if ae == 0xFF and am and not am & 0x400000: return a | 0x400000
    if be == 0xFF and not bm:
        if (ae == 0 and not am and not b >> 31) or (ae == 0xFF and not am and b >> 31):
            return 0xFFC00000
        if ae == 0xFF and am: return 0x7F800000 if not b >> 31 else 0
        return (a & 0x80000000) | (0x7F800000 if not b >> 31 else 0)
    if ae == 0xFF and am: return a
    if be == 0xFF and bm: return b | 0x400000
    if ae == 0xFF or (ae == 0 and not am): return a
    fa = struct.unpack("<f", struct.pack("<I", a))[0]
    fb = struct.unpack("<f", struct.pack("<I", b))[0]
    e = max(-300, min(300, math.floor(fb)))
    try:
        return struct.unpack("<I", struct.pack("<f", math.ldexp(fa, e)))[0]
    except OverflowError:
        return (a & 0x80000000) | 0x7F800000

OLD = (0x99AABBCCDDEEFF00 << 64) | 0x3F80000040000000 | (0xFF << 300)

def srcvec(a):
    return (0x1122334455667788 << 64) | 0xDEADBEEF00000000 | a

class MaskedMemDestAbove15Vscalefss(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0x55, 0x0A, 0x2D, 0x48, 0x08], "vscalefss", 17, ("m", 0, None, 1, 32, False), 4, 2 | 5 << 8, 7),
                    ([0x62, 0x22, 0x2D, 0x83, 0x2D, 0x4C, 0x81, 0x10], "vscalefss", 25, ("m", 1, 8, 4, 64, False), 4, 3 | 8 | 26 << 8, 8),
                    ([0x62, 0x62, 0x0D, 0x87, 0x2D, 0x38], "vscalefss", 31, ("m", 0, None, 1, 0, False), 4, 7 | 8 | 30 << 8, 6),
                    ([0x62, 0xE2, 0x7D, 0x09, 0x2D, 0x05, 0x10, 0x00, 0x00, 0x00], "vscalefss", 16, ("m", None, None, 1, 26, False), 4, 1, 10),
                    ([0x62, 0xE2, 0x55, 0x8A, 0x2D, 0x48, 0x08], "vscalefss", 17, ("m", 0, None, 1, 32, False), 4, 2 | 8 | 5 << 8, 7),
                ]
                for raw, op, a, b, width, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), b, width, cc, size))
                base = [0x62, 0xE2, 0x55, 0x0A, 0x2D, 0x48, 0x08]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (1, 0xE0), (1, 0xEA),
                                 (2, 0xD5), (2, 0x51), (2, 0x54), (2, 0x56), (2, 0x57),
                                 (3, 0x2A), (3, 0x4A), (3, 0x6A), (3, 0x1A), (3, 0x08),
                                 (4, 0x2C), (4, 0x2E),
                                 (5, 0xC8)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask, zero in [(1, False), (0, False), (0, True), (0xFE, True), (0xFF, True), (0xFE, False), (2, True)]:
                    p2 = 0x87 if zero else 0x07
                    sv = srcvec(0x3FC00000)
                    m = machine(mod, zmm={31: OLD, 30: sv},
                                k={7: mask}, mem={0: (4, 0x40000000)})
                    m.step(dec(mod, [0x62, 0x62, 0x0D, p2, 0x2D, 0x38]))
                    if mask & 1: low = scale(0x3FC00000, 0x40000000)
                    elif zero: low = 0
                    else: low = OLD & 0xFFFFFFFF
                    want = low | sv & ~0xFFFFFFFF & ((1 << 128) - 1)
                    self.assertEqual(m.zmm[31], want)
                    self.assertEqual(m.xmm[31], want)
                srcs = [0x3FC00000, 0xBFC00000, 0x3F800000, 0x00000000, 0x80000000,
                        0x7F800000, 0xFF800000, 0x7FC00001, 0x7F800001, 0xFFC12345,
                        0x00000001, 0x007FFFFF, 0x807FFFFF, 0x7F7FFFFF, 0xFF7FFFFF,
                        0x00800000, 0x3F800001, 0x4B000001, 0x358637BD, 0x7EFFFFFF,
                        0x01000000]
                mems = [0x40000000, 0x402B3333, 0xC0000000, 0xBF800000, 0x00000000,
                        0x80000000, 0x42C80000, 0xC2C80000, 0x43000000, 0xC3000000,
                        0x7F800000, 0xFF800000, 0x7FC00001, 0x7F800001, 0xFFC12345,
                        0x00000001, 0x3F000000, 0xBF000000, 0x4B000000, 0xCB000000,
                        0x42FE0000, 0xC2FE0000, 0x3FC00000, 0xBFC00000, 0x501502F9,
                        0xD01502F9]
                for a in srcs:
                    for b in mems:
                        sv = srcvec(a)
                        m = machine(mod, zmm={31: OLD, 30: sv},
                                    k={7: 1}, mem={0: (4, b)})
                        m.step(dec(mod, [0x62, 0x62, 0x0D, 0x07, 0x2D, 0x38]))
                        want = scale(a, b) | sv & ~0xFFFFFFFF & ((1 << 128) - 1)
                        self.assertEqual(m.zmm[31], want, (hex(a), hex(b)))
                        self.assertEqual(m.xmm[31], want)
if __name__ == "__main__":
    unittest.main()
