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
def pack64(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out
def dbits(x): return struct.unpack("<Q", struct.pack("<d", x))[0]
def getexp(bits):
    exp, frac = (bits >> 52) & 0x7FF, bits & ((1 << 52) - 1)
    if exp == 0x7FF: return 0x7FF0000000000000
    if exp == 0 and frac == 0: return 0xFFF0000000000000
    if exp == 0: return dbits(float(frac.bit_length() - 1 - 1074))
    return dbits(float(exp - 1023))
SRC = [dbits(v) for v in [1.0,2.0,0.5,16.0,100.0,0.01,-8.0,3.0]]
OLD = [0x3FF0000000000000 + i for i in range(8)]
def model(src, old, mask, z):
    return pack64([getexp(src[i]) if mask >> i & 1 else (0 if z else old[i]) for i in range(8)])
ALL = (1 << 8) - 1
BASE = [98, 226, 253, 75, 66, 228]
BASEZ = [98, 226, 253, 203, 66, 228]
class MaskedReg512DestAbove15SrcLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 226, 253, 75, 66, 228],20,('x',4),3), ([98, 226, 253, 203, 66, 228],20,('x',4),11), ([98, 226, 253, 73, 66, 192],16,('x',0),1), ([98, 66, 253, 207, 66, 255],31,('x',15),15), ([98, 66, 253, 77, 66, 201],25,('x',9),5), ([98, 194, 253, 202, 66, 214],18,('x',14),10), ([98, 226, 253, 78, 66, 207],17,('x',7),6), ([98, 66, 253, 73, 66, 240],30,('x',8),1), ([98, 194, 253, 204, 66, 221],19,('x',13),12), ([98, 98, 253, 74, 66, 229],28,('x',5),2), ([98, 194, 253, 79, 66, 251],23,('x',11),7), ([98, 98, 253, 203, 66, 218],27,('x',2),11)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vgetexppd", ("x", a), b, 64, cc, 6))
                bad = []
                for idx, val in [(1,0xF2),(1,0xA2),(1,0xE1),(1,0xE0),(1,0xE3),(1,0x82),(2,0x7D),(2,0xFC),(2,0xFE),(2,0xFF),(2,0xED),(2,0xF9),(3,0x40),(3,0x08),(3,0x28),(3,0x68),(3,0xC8),(3,0x43),(4,0x43),(4,0x41),(4,0x4C),(5,0x64),(5,0x24),(5,0xA4)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bb = list(BASE); bb[3] = 0x48; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 1, 1 << 7, 0x3C]:
                    m = machine(mod, k={3: mask}, zmm={20: pack64(OLD), 4: pack64(SRC)})
                    m.step(dec(mod, BASE))
                    self.assertEqual(m.zmm[20], model(SRC, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[20], model(SRC, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={3: mask}, zmm={20: pack64(OLD), 4: pack64(SRC)})
                    m.step(dec(mod, BASEZ))
                    self.assertEqual(m.zmm[20], model(SRC, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: pack64(OLD), 15: pack64(SRC)})
                m.step(dec(mod, [98, 66, 253, 207, 66, 255])); self.assertEqual(m.zmm[31], model(SRC, OLD, ALL, 1))
                m = machine(mod, k={1: 0x55}, zmm={16: pack64(OLD), 0: pack64(SRC)})
                m.step(dec(mod, [98, 226, 253, 73, 66, 192])); self.assertEqual(m.zmm[16], model(SRC, OLD, 0x55, 0))
    def test_specials_and_anchors(self):
        special = [0x0000000000000000,0x8000000000000000,0x7FF0000000000000,0xFFF0000000000000,0x7FF8000000000000,0x0000000000000001,0x000FFFFFFFFFFFFF,0x3FF0000000000000]
        for mod in MODULES:
            m = machine(mod, k={3: ALL}, zmm={20: pack64(OLD), 4: pack64(special)})
            m.step(dec(mod, BASE)); self.assertEqual(m.zmm[20], model(special, OLD, ALL, 0))
            lanes = [(m.zmm[20] >> (64 * i)) & 0xFFFFFFFFFFFFFFFF for i in range(8)]
            self.assertEqual(lanes[0], 0xFFF0000000000000); self.assertEqual(lanes[1], 0xFFF0000000000000)
            self.assertEqual(lanes[2], 0x7FF0000000000000); self.assertEqual(lanes[3], 0x7FF0000000000000)
            self.assertEqual(lanes[4], 0x7FF0000000000000); self.assertEqual(lanes[5], dbits(-1074.0))
            self.assertEqual(lanes[6], dbits(-1023.0)); self.assertEqual(lanes[7], dbits(0.0))
            m = machine(mod, k={3: 0}, zmm={20: pack64(OLD), 4: pack64(SRC)})
            m.step(dec(mod, BASE)); self.assertEqual(m.zmm[20], pack64(OLD))
            m = machine(mod, k={3: 0}, zmm={20: pack64(OLD), 4: pack64(SRC)})
            m.step(dec(mod, BASEZ)); self.assertEqual(m.zmm[20], 0)
            m = machine(mod, k={3: 1 << 7}, zmm={20: pack64(OLD), 4: pack64(SRC)})
            m.step(dec(mod, BASE))
            self.assertEqual((m.zmm[20] >> 448) & 0xFFFFFFFFFFFFFFFF, getexp(SRC[7]))
            self.assertEqual(m.zmm[20] & ((1 << 448) - 1), pack64(OLD) & ((1 << 448) - 1))
            # anchors: 1.0->0, 2.0->1, 0.5->-1, 16->4, -8->3
            m = machine(mod, k={3: ALL}, zmm={20: pack64(OLD), 4: pack64(SRC)})
            m.step(dec(mod, BASE))
            got = [struct.unpack("<d", struct.pack("<Q", (m.zmm[20] >> (64*i)) & 0xFFFFFFFFFFFFFFFF))[0] for i in range(8)]
            self.assertEqual(got[:4], [0.0,1.0,-1.0,4.0]); self.assertEqual(got[6], 3.0)
if __name__ == "__main__": unittest.main()
