import sys, unittest, struct, math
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
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out
def bits(x): return int.from_bytes(struct.pack('<d', x), 'little')
S1 = [bits(1.5), bits(-2.25), 0, 0x8000000000000000, bits(float('inf')), bits(1e308), bits(5e-324), bits(-0.75)]
S2 = [bits(2.9), bits(-1.9), bits(float('inf')), bits(float('-inf')), bits(float('-inf')), bits(10.0), bits(-10.0), bits(float('nan'))]
OLD = [0x1111111111111111 * (i + 1) for i in range(8)]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1:
            a = s1[lane]; fa = struct.unpack('<d', a.to_bytes(8, 'little'))[0]; fb = struct.unpack('<d', s2[lane].to_bytes(8, 'little'))[0]; sgn = 0x8000000000000000 if a >> 63 else 0
            if fa != fa or fb != fb: out.append(0x7FF8000000000000)
            elif math.isinf(fa): out.append(0x7FF8000000000000 if (math.isinf(fb) and fb < 0) else a)
            elif fa == 0: out.append(0x7FF8000000000000 if (math.isinf(fb) and fb > 0) else a)
            elif math.isinf(fb): out.append((sgn | 0x7FF0000000000000) if fb > 0 else sgn)
            else:
                e = max(-2100, min(2100, math.floor(fb)))
                try: fr = math.ldexp(fa, e)
                except OverflowError: fr = float('-inf') if fa < 0 else float('inf')
                out.append(bits(fr) if fr != 0 else sgn)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,226,213,67,44,228],20,('x',4),339),([98,226,213,195,44,228],20,('x',4),347),([98,226,253,65,44,192],16,('x',0),257),([98,66,133,199,44,255],31,('x',15),511),([98,66,149,69,44,201],25,('x',9),469),([98,194,245,194,44,214],18,('x',14),282),([98,194,157,70,44,251],23,('x',11),454),([98,98,141,68,44,218],27,('x',2),484),([98,226,189,67,44,207],17,('x',7),387),([98,66,253,65,44,240],30,('x',8),257),([98,194,173,71,44,221],19,('x',13),423),([98,98,245,66,44,229],28,('x',5),274)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vscalefpd", ("x", a), b, 64, cc, 6))
                base = [98,226,213,67,44,228]; bad = []
                for idx, val in [(1,242),(1,162),(1,224),(1,225),(1,227),(2,85),(2,209),(2,212),(2,214),(2,215),(3,64),(3,3),(3,35),(3,99),(3,83),(3,75),(4,45),(4,43),(4,56),(5,164),(5,36),(5,100)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 1, 128, 0x3C]:
                    m = machine(mod, k={3: mask}, zmm={20: pack(OLD), 21: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98,226,213,67,44,228]))
                    self.assertEqual(m.zmm[20], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[20], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={3: mask}, zmm={20: pack(OLD), 21: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98,226,213,195,44,228]))
                    self.assertEqual(m.zmm[20], model(S1, S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 255}, zmm={31: pack(S1), 15: pack(S2)})
                m.step(dec(mod, [98,66,133,199,44,255])); self.assertEqual(m.zmm[31], model(S1, S2, S1, 255, 1))
                m = machine(mod, k={1: 0x55}, zmm={30: pack(OLD), 16: pack(S1), 8: pack(S2)})
                m.step(dec(mod, [98,66,253,65,44,240])); self.assertEqual(m.zmm[30], model(S1, S2, OLD, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={20: pack(S1), 4: pack(S2)})
                m.step(dec(mod, [98,226,221,67,44,228])); self.assertEqual(m.zmm[20], model(S1, S2, S1, 0xAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: 255}, zmm={20: pack(OLD), 21: pack(S1), 4: pack(S2)})
            m.step(dec(mod, [98,226,213,67,44,228])); self.assertEqual(m.zmm[20], model(S1, S2, OLD, 255, 0))
            # lane0: 1.5 * 2**floor(2.9)=1.5*4=6.0; lane1: -2.25*2**floor(-1.9)=-2.25/4
            self.assertEqual(struct.unpack('<d', (m.zmm[20] & 0xFFFFFFFFFFFFFFFF).to_bytes(8, 'little'))[0], 6.0)
            self.assertEqual(struct.unpack('<d', ((m.zmm[20] >> 64) & 0xFFFFFFFFFFFFFFFF).to_bytes(8, 'little'))[0], -0.5625)
            m = machine(mod, k={3: 0}, zmm={20: pack(OLD), 21: pack(S1), 4: pack(S2)})
            m.step(dec(mod, [98,226,213,67,44,228])); self.assertEqual(m.zmm[20], pack(OLD))
            m = machine(mod, k={3: 0}, zmm={20: pack(OLD), 21: pack(S1), 4: pack(S2)})
            m.step(dec(mod, [98,226,213,195,44,228])); self.assertEqual(m.zmm[20], 0)
if __name__ == "__main__": unittest.main()
