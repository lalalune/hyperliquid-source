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
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xffff) << (16 * i)
    return out
S1 = [0, 1, 65535, 32768, 32767, 12345, 48879, 2, 256, 255, 42, 65534, 1000, 21845, 43690, 7, 0, 32769, 4660, 43981, 999, 240, 61455, 3, 65280, 255, 31337, 57005, 48879, 4369, 8738, 65535]
S2 = [0, 65535, 1, 32768, 1, 54321, 257, 32768, 256, 257, 65535, 2, 1000, 43690, 21845, 65535, 1, 32767, 17185, 56506, 111, 3855, 61680, 65535, 255, 65280, 1234, 44510, 61374, 8738, 4369, 0]
OLD = [9, 8, 7, 6, 5, 4, 3, 2, 1, 65535, 32768, 32767, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(32):
        if mask >> lane & 1: out.append((s1[lane] - s2[lane]) & 0xFFFF)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [([98, 225, 85, 74, 249, 204], 17, ('x', 4), 82, 6), ([98, 225, 85, 202, 249, 204], 17, ('x', 4), 90, 6), ([98, 33, 93, 199, 249, 252], 31, ('x', 20), 335, 6), ([98, 225, 125, 73, 249, 192], 16, ('x', 0), 1, 6), ([98, 129, 85, 74, 249, 207], 17, ('x', 31), 82, 6), ([98, 33, 125, 67, 249, 192], 24, ('x', 16), 259, 6), ([98, 65, 53, 205, 249, 201], 25, ('x', 9), 157, 6), ([98, 161, 117, 70, 249, 225], 20, ('x', 17), 278, 6), ([98, 161, 117, 66, 249, 201], 17, ('x', 17), 274, 6), ([98, 1, 101, 76, 249, 244], 30, ('x', 28), 52, 6)]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpsubw", ("x", a), b, 64, cc, size))
                base = [98, 225, 85, 74, 249, 204]
                bad = []
                for idx, val in [(1, 241), (1, 224), (1, 226), (1, 227), (1, 233), (1, 229), (2, 213), (2, 84), (2, 86), (2, 87), (2, 80), (3, 10), (3, 42), (3, 106), (3, 90), (3, 72), (4, 248), (4, 250), (4, 0), (4, 255), (5, 76), (5, 12), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 4294967295, 2863311530, 1431655765, 2147483649, 267390960, 8589934591, 4294967295]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 225, 85, 74, 249, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 225, 85, 202, 249, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 2964369584}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 161, 117, 66, 249, 201]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 2964369584, 0))
                m = machine(mod, k={5: 3233857728}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 65, 53, 205, 249, 201]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 3233857728, 1))
                m = machine(mod, k={7: 4042322160}, zmm={31: pack(OLD), 20: pack(S1)})
                m.step(dec(mod, [98, 33, 93, 199, 249, 252]))
                self.assertEqual(m.zmm[31], model(S1, S1, OLD, 4042322160, 1))
if __name__ == "__main__": unittest.main()
