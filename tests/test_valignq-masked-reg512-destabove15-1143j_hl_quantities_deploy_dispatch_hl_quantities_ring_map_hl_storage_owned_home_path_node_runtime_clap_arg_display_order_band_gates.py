import sys, unittest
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
BITS = 64; LANES = 8; LMASK = (1 << BITS) - 1
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & LMASK) << (BITS * i)
    return out
S1 = [11529215046068469760, 11529215046068469761, 11529215046068469762, 11529215046068469763, 11529215046068469764, 11529215046068469765, 11529215046068469766, 11529215046068469767]
S2 = [12682136550675316736, 12682136550675316737, 12682136550675316738, 12682136550675316739, 12682136550675316740, 12682136550675316741, 12682136550675316742, 12682136550675316743]
OLD = [13835058055282163712, 13835058055282163713, 13835058055282163714, 13835058055282163715, 13835058055282163716, 13835058055282163717, 13835058055282163718, 13835058055282163719]
def model(s1, s2, old, mask, z, imm):
    concat = pack(s1) << 512 | pack(s2)
    shifted = concat >> ((imm & 7) * 64)
    out = []
    for lane in range(LANES):
        if mask >> lane & 1: out.append((shifted >> (64 * lane)) & LMASK)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [([98, 227, 213, 74, 3, 204, 1], 17, ('x', 4), 594, 7), ([98, 227, 213, 202, 3, 204, 228], 17, ('x', 4), 116826, 7), ([98, 3, 221, 199, 3, 252, 0], 31, ('x', 28), 335, 7), ([98, 227, 253, 73, 3, 192, 255], 16, ('x', 0), 130561, 7), ([98, 131, 213, 74, 3, 207, 7], 17, ('x', 31), 3666, 7), ([98, 35, 253, 67, 3, 192, 2], 24, ('x', 16), 1283, 7), ([98, 67, 181, 205, 3, 201, 147], 25, ('x', 9), 75421, 7), ([98, 163, 245, 70, 3, 225, 39], 20, ('x', 17), 20246, 7), ([98, 163, 245, 66, 3, 201, 177], 17, ('x', 17), 90898, 7), ([98, 35, 157, 68, 3, 244, 108], 30, ('x', 20), 55748, 7)]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("valignq", ("x", a), b, 64, cc, size))
                base = [98, 227, 213, 74, 3, 204, 1]
                bad = []
                for idx, val in [(1, 224), (1, 225), (1, 226), (1, 243), (2, 85), (2, 209), (2, 212), (2, 214), (2, 215), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (4, 39), (4, 37), (4, 112), (4, 0), (5, 12), (5, 76), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 43690, 21845, 129, 15420, 511, 65535]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 227, 213, 74, 3, 204, 1]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0, 0x01), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0, 0x01) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 227, 213, 202, 3, 204, 228]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1, 0xE4), hex(mask))
                m = machine(mod, k={2: 0xb0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 163, 245, 66, 3, 201, 177]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xb0, 0, 0xB1))
                for imm in range(256):
                    raw = list([98, 227, 213, 74, 3, 204, 1]); raw[6] = imm
                    m = machine(mod, k={2: 0xFF}, zmm={17: pack(OLD), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, raw))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, 0xFF, 0, imm), hex(imm))
                m = machine(mod, k={5: 0xc0}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 67, 181, 205, 3, 201, 147]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xc0, 1, 0x93))
                m = machine(mod, k={7: 0xf0}, zmm={31: pack(OLD), 20: pack(S1), 28: pack(S2)})
                m.step(dec(mod, [98, 3, 221, 199, 3, 252, 0]))
                self.assertEqual(m.zmm[31], model(S1, S2, OLD, 0xf0, 1, 0x00))
if __name__ == "__main__": unittest.main()
