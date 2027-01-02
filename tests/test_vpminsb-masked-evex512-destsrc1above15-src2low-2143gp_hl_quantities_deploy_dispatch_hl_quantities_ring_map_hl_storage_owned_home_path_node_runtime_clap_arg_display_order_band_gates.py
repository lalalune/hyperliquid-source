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
def pack8(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out
A = [(i * 37 + 11) & 0xFF for i in range(64)]
A2 = [(i * 53 + 200) & 0xFF for i in range(64)]
B = [(i * 91 + 7) & 0xFF for i in range(64)]
OLD = [0xA0 + (i & 0x1F) for i in range(64)]
def s8(v): return v - 256 if v & 0x80 else v
def model(a, b, old, mask, z):
    return pack8([(min(s8(a[i]), s8(b[i])) & 0xFF) if mask >> i & 1 else (0 if z else old[i]) for i in range(64)])
ALL = (1 << 64) - 1
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,226,85,67,56,228],20,('x',4),339),([98,226,85,195,56,228],20,('x',4),347),([98,226,125,65,56,192],16,('x',0),257),([98,66,5,199,56,255],31,('x',15),511),([98,66,21,69,56,201],25,('x',9),469),([98,194,117,194,56,214],18,('x',14),282),([98,194,29,70,56,251],23,('x',11),454),([98,98,13,68,56,218],27,('x',2),484),([98,226,61,67,56,207],17,('x',7),387),([98,66,125,65,56,240],30,('x',8),257),([98,194,45,71,56,221],19,('x',13),423),([98,98,109,66,56,229],28,('x',5),290)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpminsb", ("x", a), b, 64, cc, 6))
                base = [98,226,85,67,56,228]
                bad = []
                for idx, val in [(1,242),(1,162),(1,224),(1,225),(1,227),(1,234),(2,213),(2,84),(2,86),(2,87),(2,81),(3,64),(3,3),(3,35),(3,99),(3,83),(3,75),(4,63),(4,65),(4,253),(4,60),(4,102),(5,164),(5,36),(5,100)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, 0x8000000000000001, 0x0F0F0F0F0F0F0F0F, 0xF0F0F0F0F0F0F0F0, 1, 1 << 63, 0x0123456789ABCDEF]:
                    m = machine(mod, k={3: mask}, zmm={20: pack8(OLD), 21: pack8(A), 4: pack8(B)})
                    m.step(dec(mod, [98,226,85,67,56,228]))
                    self.assertEqual(m.zmm[20], model(A, B, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[20], model(A, B, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={3: mask}, zmm={20: pack8(OLD), 21: pack8(A), 4: pack8(B)})
                    m.step(dec(mod, [98,226,85,195,56,228]))
                    self.assertEqual(m.zmm[20], model(A, B, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: pack8(A2), 15: pack8(B)})
                m.step(dec(mod, [98,66,5,199,56,255])); self.assertEqual(m.zmm[31], model(A2, B, A2, ALL, 1))
                m = machine(mod, k={1: 0x5555555555555555}, zmm={30: pack8(OLD), 16: pack8(A), 8: pack8(B)})
                m.step(dec(mod, [98,66,125,65,56,240])); self.assertEqual(m.zmm[30], model(A, B, OLD, 0x5555555555555555, 0))
                m = machine(mod, k={5: 0xAAAAAAAAAAAAAAAA}, zmm={25: pack8(OLD), 29: pack8(A2), 9: pack8(B)})
                m.step(dec(mod, [98,66,21,69,56,201])); self.assertEqual(m.zmm[25], model(A2, B, OLD, 0xAAAAAAAAAAAAAAAA, 0))
                m = machine(mod, k={2: ALL}, zmm={18: pack8(OLD), 17: pack8(A), 14: pack8(B)})
                m.step(dec(mod, [98,194,117,194,56,214])); self.assertEqual(m.zmm[18], model(A, B, OLD, ALL, 1))
                m = machine(mod, k={3: 0xAAAAAAAAAAAAAAAA}, zmm={20: pack8(A), 4: pack8(B)})
                m.step(dec(mod, [98,226,93,67,56,228])); self.assertEqual(m.zmm[20], model(A, B, A, 0xAAAAAAAAAAAAAAAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: ALL}, zmm={20: pack8(OLD), 21: pack8(A), 4: pack8(B)})
            m.step(dec(mod, [98,226,85,67,56,228])); self.assertEqual(m.zmm[20], model(A, B, OLD, ALL, 0))
            m = machine(mod, k={3: 0}, zmm={20: pack8(OLD), 21: pack8(A), 4: pack8(B)})
            m.step(dec(mod, [98,226,85,67,56,228])); self.assertEqual(m.zmm[20], pack8(OLD))
            m = machine(mod, k={3: 0}, zmm={20: pack8(OLD), 21: pack8(A), 4: pack8(B)})
            m.step(dec(mod, [98,226,85,195,56,228])); self.assertEqual(m.zmm[20], 0)
            m = machine(mod, k={3: 1 << 63}, zmm={20: pack8(OLD), 21: pack8(A), 4: pack8(B)})
            m.step(dec(mod, [98,226,85,67,56,228]))
            self.assertEqual((m.zmm[20] >> 504) & 0xFF, min(s8(A[63]), s8(B[63])) & 0xFF)
            self.assertEqual(m.zmm[20] & ((1 << 504) - 1), pack8(OLD) & ((1 << 504) - 1))
            m = machine(mod, k={3: 1}, zmm={20: pack8(OLD), 21: pack8(A), 4: pack8(B)})
            m.step(dec(mod, [98,226,85,195,56,228]))
            self.assertEqual(m.zmm[20] & 0xFF, min(s8(A[0]), s8(B[0])) & 0xFF); self.assertEqual(m.zmm[20] >> 8, 0)
if __name__ == "__main__": unittest.main()
