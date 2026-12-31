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
BITS = 32; LANES = 16; LMASK = (1 << BITS) - 1
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & LMASK) << (BITS * i)
    return out
S1 = [286326784, 286326785, 286326786, 286326787, 286326788, 286326789, 286326790, 286326791, 286326792, 286326793, 286326794, 286326795, 286326796, 286326797, 286326798, 286326799]
S2 = [572653568, 572653569, 572653570, 572653571, 572653572, 572653573, 572653574, 572653575, 572653576, 572653577, 572653578, 572653579, 572653580, 572653581, 572653582, 572653583]
OLD = [858980352, 858980353, 858980354, 858980355, 858980356, 858980357, 858980358, 858980359, 858980360, 858980361, 858980362, 858980363, 858980364, 858980365, 858980366, 858980367]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(LANES):
        if mask >> lane & 1: out.append((s1 if lane % 2 == 0 else s2)[(lane // 4) * 4 + (lane % 4) // 2 + 2] & LMASK)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [([98, 225, 85, 74, 106, 204], 17, ('x', 4), 82, 6), ([98, 225, 85, 202, 106, 204], 17, ('x', 4), 90, 6), ([98, 33, 93, 199, 106, 252], 31, ('x', 20), 335, 6), ([98, 225, 125, 73, 106, 192], 16, ('x', 0), 1, 6), ([98, 129, 85, 74, 106, 207], 17, ('x', 31), 82, 6), ([98, 33, 125, 67, 106, 192], 24, ('x', 16), 259, 6), ([98, 65, 53, 205, 106, 201], 25, ('x', 9), 157, 6), ([98, 161, 117, 70, 106, 225], 20, ('x', 17), 278, 6), ([98, 161, 117, 66, 106, 201], 17, ('x', 17), 274, 6), ([98, 1, 101, 76, 106, 244], 30, ('x', 28), 52, 6)]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpunpckhdq", ("x", a), b, 64, cc, size))
                base = [98, 225, 85, 74, 106, 204]
                bad = []
                for idx, val in [(1, 241), (1, 224), (1, 226), (1, 227), (1, 233), (1, 229), (2, 213), (2, 84), (2, 86), (2, 87), (2, 81), (3, 10), (3, 42), (3, 106), (3, 90), (3, 72), (4, 98), (4, 254), (4, 0), (4, 255), (5, 76), (5, 12), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 43690, 21845, 32769, 255, 131071, 16777215]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 225, 85, 74, 106, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 225, 85, 202, 106, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xcccc}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 161, 117, 66, 106, 201]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xcccc, 0))
                m = machine(mod, k={5: 0xcccc}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 65, 53, 205, 106, 201]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xcccc, 1))
                m = machine(mod, k={7: 0xff00}, zmm={31: pack(OLD), 20: pack(S1)})
                m.step(dec(mod, [98, 33, 93, 199, 106, 252]))
                self.assertEqual(m.zmm[31], model(S1, S1, OLD, 0xff00, 1))
if __name__ == "__main__": unittest.main()
