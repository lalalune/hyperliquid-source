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

def packf(vals):
    out = 0
    for i, v in enumerate(vals):
        bits = v if isinstance(v, int) else struct.unpack("<I", struct.pack("<f", v))[0]
        out |= (bits & 0xFFFFFFFF) << (32 * i)
    return out

S1 = [8.0, 9.0, -12.0, 7.0, 100.0, 1.0, 0.0, -3.0, 5.5, 0x7FC00001, 2.0, -1.0, 1234.5, 0.25, -0.0, 42.0]
S2 = [2.0, 4.0, 3.0, 2.0, 8.0, 3.0, 0.0, 0.0, -0.5, 2.0, 0xFF800000, 4.0, 10.0, 0.5, 2.0, -7.0]
OLD = [float(i + 1) for i in range(16)]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1:
            a = s1[lane] if isinstance(s1[lane], int) else struct.unpack("<I", struct.pack("<f", s1[lane]))[0]
            b = s2[lane] if isinstance(s2[lane], int) else struct.unpack("<I", struct.pack("<f", s2[lane]))[0]
            nan = None
            for bits in (a, b):
                if (bits >> 23) & 0xFF == 0xFF and bits & ((1 << 23) - 1):
                    nan = bits | (1 << 22); break
            if nan is not None:
                out.append(nan)
            else:
                left = struct.unpack("<f", struct.pack("<I", a))[0]
                right = struct.unpack("<f", struct.pack("<I", b))[0]
                value = left / right if right else math.copysign(math.inf, left) * math.copysign(1.0, right) if left == left and left else math.nan
                if value != value:
                    out.append(0xFFC00000)
                else:
                    try:
                        out.append(struct.unpack("<I", struct.pack("<f", value))[0])
                    except OverflowError:
                        out.append(0xFF800000 if value < 0 else 0x7F800000)
        elif z:
            out.append(0)
        else:
            out.append(old[lane])
    return packf(out)

class MaskedReg512DestAbove15Vdivps(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # GNU as encodings: vdivps zmm17{k2},zmm5,zmm4 / {z} /
                # zmm31{k7}{z},zmm20,zmm31 / zmm16{k1},zmm0,zmm0 /
                # zmm17{k2},zmm5,zmm31 / zmm24{k3},zmm16,zmm0 /
                # zmm25{k5}{z},zmm9,zmm9 / zmm20{k6},zmm17,zmm1 /
                # zmm17{k2},zmm17,zmm17
                cases = [ ([0x62, 0xE1, 0x54, 0x4A, 0x5E, 0xCC], 17, ("x", 4), 82, 6), ([0x62, 0xE1, 0x54, 0xCA, 0x5E, 0xCC], 17, ("x", 4), 90, 6), ([0x62, 0x01, 0x5C, 0xC7, 0x5E, 0xFF], 31, ("x", 31), 335, 6), ([0x62, 0xE1, 0x7C, 0x49, 0x5E, 0xC0], 16, ("x", 0), 1, 6), ([0x62, 0x81, 0x54, 0x4A, 0x5E, 0xCF], 17, ("x", 31), 82, 6), ([0x62, 0x61, 0x7C, 0x43, 0x5E, 0xC0], 24, ("x", 0), 259, 6), ([0x62, 0x41, 0x34, 0xCD, 0x5E, 0xC9], 25, ("x", 9), 157, 6), ([0x62, 0xE1, 0x74, 0x46, 0x5E, 0xE1], 20, ("x", 1), 278, 6), ([0x62, 0xA1, 0x74, 0x42, 0x5E, 0xC9], 17, ("x", 17), 274, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vdivps", ("x", a), b, 64, cc, size))
                base = [0x62, 0xE1, 0x54, 0x4A, 0x5E, 0xCC]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE0), (1, 0xE2), (1, 0xE3), (2, 0xD4), (2, 0x55), (2, 0x56), (2, 0x57), (2, 0x50), (3, 0x0A), (3, 0x2A), (3, 0x6A), (3, 0x5A), (3, 0x48), (4, 0x5D), (4, 0x58), (4, 0xFF), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFF, 0xAAAA, 0x5555, 0x8001, 0x0FF0, 0x1FFFF, 0xFFFFFFFF]:
                    m = machine(mod, k={2: mask}, zmm={17: packf(OLD) | (0xFF << 512), 5: packf(S1), 4: packf(S2)})
                    m.step(dec(mod, [0x62, 0xE1, 0x54, 0x4A, 0x5E, 0xCC]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: packf(OLD) | (0xFF << 512), 5: packf(S1), 4: packf(S2)})
                    m.step(dec(mod, [0x62, 0xE1, 0x54, 0xCA, 0x5E, 0xCC]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xB0B0}, zmm={17: packf(S1)})
                m.step(dec(mod, [0x62, 0xA1, 0x74, 0x42, 0x5E, 0xC9]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xB0B0, 0))
                m = machine(mod, k={5: 0xC0C0}, zmm={25: packf(OLD), 9: packf(S2)})
                m.step(dec(mod, [0x62, 0x41, 0x34, 0xCD, 0x5E, 0xC9]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xC0C0, 1))
if __name__ == "__main__": unittest.main()
