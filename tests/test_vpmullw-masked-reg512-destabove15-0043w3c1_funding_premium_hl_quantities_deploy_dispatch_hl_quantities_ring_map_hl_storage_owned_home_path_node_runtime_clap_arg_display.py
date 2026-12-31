import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import funding_premium115  # noqa: E402
import hl_quantities_deploy_dispatch_115  # noqa: E402
import hl_quantities_ring_map_115  # noqa: E402
import hl_storage_owned_home_path_115  # noqa: E402
import node_runtime_clap_arg_display_115  # noqa: E402
MODULES = [funding_premium115, hl_quantities_deploy_dispatch_115, hl_quantities_ring_map_115, hl_storage_owned_home_path_115, node_runtime_clap_arg_display_115]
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
S1 = [65535, 32768, 32767, 0, 1, 65534, 4660, 43981, 9029, 13398, 17767, 22136, 26505, 30874, 35243, 39612, 43981, 48350, 52719, 57088, 61457, 290, 4659, 9028, 13397, 17766, 22135, 26504, 30873, 35242, 39611, 43980]
S2 = [65535, 2, 32768, 65535, 32768, 3, 4096, 257, 273, 4128, 7983, 11838, 15693, 19548, 23403, 27258, 31113, 34968, 38823, 42678, 46533, 50388, 54243, 58098, 61953, 272, 4127, 7982, 11837, 15692, 19547, 23402]
OLD = [42405, 4660, 65535, 32768, 13107, 21845, 30583, 39321, 48059, 56797, 65535, 8737, 17475, 26213, 34951, 43689, 52427, 61165, 4367, 13105, 21843, 30581, 39319, 48057, 56795, 65533, 8735, 17473, 26211, 34949, 43687, 52425]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(LANES):
        if mask >> lane & 1:
            out.append((s1[lane] * s2[lane]) & 0xFFFF)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [([98, 225, 85, 74, 213, 204], 17, ('x', 4), 82, 6), ([98, 225, 85, 202, 213, 204], 17, ('x', 4), 90, 6), ([98, 33, 125, 199, 213, 252], 31, ('x', 20), 271, 6), ([98, 225, 117, 65, 213, 192], 16, ('x', 0), 273, 6), ([98, 129, 85, 74, 213, 207], 17, ('x', 31), 82, 6), ([98, 33, 125, 67, 213, 192], 24, ('x', 16), 259, 6), ([98, 65, 53, 205, 213, 201], 25, ('x', 9), 157, 6), ([98, 161, 117, 70, 213, 225], 20, ('x', 17), 278, 6), ([98, 161, 117, 66, 213, 201], 17, ('x', 17), 274, 6), ([98, 1, 101, 76, 213, 244], 30, ('x', 28), 52, 6)]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmullw", ("x", a), b, 64, cc, size))
                base = [98, 225, 85, 74, 213, 204]
                bad = []
                for idx, val in [(1, 224), (1, 226), (1, 227), (1, 241), (2, 213), (2, 81), (2, 84), (2, 86), (2, 87), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (4, 212), (4, 214), (4, 255), (4, 0), (5, 12), (5, 76), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 4294967295, 2863311530, 1431655765, 2147483649, 1010580540, 8589934591, 1099511627775]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 225, 85, 74, 213, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 225, 85, 202, 213, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xb0b0b0b0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 161, 117, 66, 213, 201]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xb0b0b0b0, 0))
                m = machine(mod, k={5: 0xc0c0c0c0}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 65, 53, 205, 213, 201]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xc0c0c0c0, 1))
                m = machine(mod, k={7: 0xf0f0f0f0}, zmm={31: pack(OLD), 16: pack(S1), 20: pack(S1)})
                m.step(dec(mod, [98, 33, 125, 199, 213, 252]))
                self.assertEqual(m.zmm[31], model(S1, S1, OLD, 0xf0f0f0f0, 1))
if __name__ == "__main__": unittest.main()
