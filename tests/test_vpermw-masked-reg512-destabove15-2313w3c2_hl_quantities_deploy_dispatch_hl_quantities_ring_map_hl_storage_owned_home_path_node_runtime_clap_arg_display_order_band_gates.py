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
BITS = 16; LANES = 32; LMASK = (1 << BITS) - 1
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & LMASK) << (BITS * i)
    return out
S1 = [65509, 42258, 23071, 65516, 42265, 23046, 65523, 42240, 23053, 65530, 42247, 23060, 65505, 42254, 23067, 65512, 42261, 23042, 65519, 42268, 23049, 65526, 42243, 23056, 65533, 42250, 23063, 65508, 42257, 23070, 65515, 42264]
S2 = [4096, 4353, 4610, 4867, 5124, 5381, 5638, 5895, 6152, 6409, 6666, 6923, 7180, 7437, 7694, 7951, 8208, 8465, 8722, 8979, 9236, 9493, 9750, 10007, 10264, 10521, 10778, 11035, 11292, 11549, 11806, 12063]
OLD = [42240, 42001, 42786, 42547, 41284, 41045, 41830, 41591, 44424, 44185, 44970, 44731, 43468, 43229, 44014, 43775, 46096, 46881, 46642, 45379, 45140, 45925, 45686, 48519, 48280, 49065, 48826, 47563, 47324, 48109, 47870, 33807]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(LANES):
        if mask >> lane & 1:
            out.append(s2[s1[lane] & 31])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [([98, 226, 213, 74, 141, 204], 17, ('x', 4), 82, 6), ([98, 226, 213, 202, 141, 204], 17, ('x', 4), 90, 6), ([98, 34, 253, 199, 141, 252], 31, ('x', 20), 271, 6), ([98, 226, 245, 65, 141, 192], 16, ('x', 0), 273, 6), ([98, 130, 213, 74, 141, 207], 17, ('x', 31), 82, 6), ([98, 34, 253, 67, 141, 192], 24, ('x', 16), 259, 6), ([98, 66, 181, 205, 141, 201], 25, ('x', 9), 157, 6), ([98, 162, 245, 70, 141, 225], 20, ('x', 17), 278, 6), ([98, 162, 245, 66, 141, 201], 17, ('x', 17), 274, 6), ([98, 2, 229, 76, 141, 244], 30, ('x', 28), 52, 6)]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermw", ("x", a), b, 64, cc, size))
                base = [98, 226, 213, 74, 141, 204]
                bad = []
                for idx, val in [(1, 242), (1, 224), (1, 225), (1, 227), (1, 234), (1, 230), (2, 85), (2, 212), (2, 214), (2, 215), (2, 209), (3, 10), (3, 42), (3, 106), (3, 90), (3, 72), (4, 219), (4, 140), (4, 142), (4, 255), (5, 76), (5, 12), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 4294967295, 2863311530, 1431655765, 2147483649, 1010580540, 8589934591, 1099511627775]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 226, 213, 74, 141, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 226, 213, 202, 141, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xb0b0b0b0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 162, 245, 66, 141, 201]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xb0b0b0b0, 0))
                m = machine(mod, k={5: 0xc0c0c0c0}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 66, 181, 205, 141, 201]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xc0c0c0c0, 1))
                m = machine(mod, k={7: 0xf0f0f0f0}, zmm={31: pack(OLD), 16: pack(S1), 20: pack(S1)})
                m.step(dec(mod, [98, 34, 253, 199, 141, 252]))
                self.assertEqual(m.zmm[31], model(S1, S1, OLD, 0xf0f0f0f0, 1))
if __name__ == "__main__": unittest.main()
