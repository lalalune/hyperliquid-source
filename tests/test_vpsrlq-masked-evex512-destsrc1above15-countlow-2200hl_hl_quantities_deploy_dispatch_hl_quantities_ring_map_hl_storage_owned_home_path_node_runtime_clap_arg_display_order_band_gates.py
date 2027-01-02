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
def pack64(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out
A = [0x8000000000000001, 0x0123456789ABCDEF, 0xFFFFFFFFFFFFFFFF, 0x4000000000000000, 0xDEADBEEFCAFEBABE, 0x0000000100000000, 0xA5A5A5A5A5A5A5A5, 0x8000000000000000]
A2 = [0x1111111111111111 * (i + 1) & ((1 << 64) - 1) for i in range(8)]
OLD = [0xA000000000000000 + i for i in range(8)]
def model(a, count, old, mask, z):
    return pack64([((0 if count >= 64 else a[i] >> count) if mask >> i & 1 else (0 if z else old[i])) for i in range(8)])
ALL = 0xFF
class MaskedReg512DestSrc1Above15CountLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,225,213,67,211,228],20,('x',4),339),([98,225,213,195,211,228],20,('x',4),347),([98,225,253,65,211,192],16,('x',0),257),([98,65,133,199,211,255],31,('x',15),511),([98,65,149,69,211,201],25,('x',9),469),([98,193,245,194,211,214],18,('x',14),282),([98,225,221,67,211,228],20,('x',4),323)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpsrlq", ("x", a), b, 64, cc, 6))
                base = [98,225,213,67,211,228]
                bad = []
                for idx, val in [(1,176),(1,161),(1,224),(1,226),(1,227),(2,85),(2,212),(2,214),(2,215),(2,209),(3,64),(3,3),(3,35),(3,99),(3,83),(3,75),(4,210),(4,212),(4,56),(4,243),(5,164),(5,36),(5,100)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for count in [0, 1, 7, 31, 32, 63, 64, 65, 127, 255, (1 << 64) - 1]:
                    for mask in [0, ALL, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 1, 1 << 7]:
                        m = machine(mod, k={3: mask}, zmm={20: pack64(OLD), 21: pack64(A), 4: count | (0xFFFF << 64)})
                        m.step(dec(mod, [98,225,213,67,211,228]))
                        self.assertEqual(m.zmm[20], model(A, count, OLD, mask, 0), (count, hex(mask)))
                        self.assertEqual(m.xmm[20], model(A, count, OLD, mask, 0) & ((1 << 128) - 1), (count, hex(mask)))
                        m = machine(mod, k={3: mask}, zmm={20: pack64(OLD), 21: pack64(A), 4: count})
                        m.step(dec(mod, [98,225,213,195,211,228]))
                        self.assertEqual(m.zmm[20], model(A, count, OLD, mask, 1), (count, hex(mask)))
                m = machine(mod, k={7: ALL}, zmm={31: pack64(A2), 15: 63})
                m.step(dec(mod, [98,65,133,199,211,255])); self.assertEqual(m.zmm[31], model(A2, 63, A2, ALL, 1))
                m = machine(mod, k={1: 0x55}, zmm={16: pack64(OLD), 0: 1})
                m.step(dec(mod, [98,225,253,65,211,192])); self.assertEqual(m.zmm[16], model(OLD, 1, OLD, 0x55, 0))
                m = machine(mod, k={5: 0xAA}, zmm={25: pack64(OLD), 29: pack64(A2), 9: 32})
                m.step(dec(mod, [98,65,149,69,211,201])); self.assertEqual(m.zmm[25], model(A2, 32, OLD, 0xAA, 0))
                m = machine(mod, k={2: ALL}, zmm={18: pack64(OLD), 17: pack64(A), 14: 64})
                m.step(dec(mod, [98,193,245,194,211,214])); self.assertEqual(m.zmm[18], model(A, 64, OLD, ALL, 1))
                m = machine(mod, k={3: 0xAA}, zmm={20: pack64(A), 4: 7})
                m.step(dec(mod, [98,225,221,67,211,228])); self.assertEqual(m.zmm[20], model(A, 7, A, 0xAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: ALL}, zmm={20: pack64(OLD), 21: pack64(A), 4: 1})
            m.step(dec(mod, [98,225,213,67,211,228])); self.assertEqual(m.zmm[20], model(A, 1, OLD, ALL, 0))
            m = machine(mod, k={3: 0}, zmm={20: pack64(OLD), 21: pack64(A), 4: 1})
            m.step(dec(mod, [98,225,213,67,211,228])); self.assertEqual(m.zmm[20], pack64(OLD))
            m = machine(mod, k={3: 0}, zmm={20: pack64(OLD), 21: pack64(A), 4: 1})
            m.step(dec(mod, [98,225,213,195,211,228])); self.assertEqual(m.zmm[20], 0)
            m = machine(mod, k={3: ALL}, zmm={20: pack64(OLD), 21: pack64(A), 4: 64})
            m.step(dec(mod, [98,225,213,67,211,228])); self.assertEqual(m.zmm[20], 0)
            m = machine(mod, k={3: 1 << 7}, zmm={20: pack64(OLD), 21: pack64(A), 4: 63})
            m.step(dec(mod, [98,225,213,67,211,228]))
            self.assertEqual((m.zmm[20] >> 448) & ((1 << 64) - 1), A[7] >> 63)
            self.assertEqual(m.zmm[20] & ((1 << 448) - 1), pack64(OLD) & ((1 << 448) - 1))
if __name__ == "__main__": unittest.main()
