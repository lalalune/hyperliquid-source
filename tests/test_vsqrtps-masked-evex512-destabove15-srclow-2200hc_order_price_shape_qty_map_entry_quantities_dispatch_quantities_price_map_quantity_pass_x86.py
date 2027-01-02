import math, struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import order_price_shape_115  # noqa: E402
import qty_map_entry_115  # noqa: E402
import quantities_dispatch115  # noqa: E402
import quantities_price_map_115  # noqa: E402
import quantity_pass_x86_115  # noqa: E402
MODULES = [order_price_shape_115, qty_map_entry_115, quantities_dispatch115, quantities_price_map_115, quantity_pass_x86_115]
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
def f32(v): return struct.unpack("<I", struct.pack("<f", v))[0]
def pack32(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
SRC = [f32(v) for v in [0.0, 1.0, 4.0, 9.0, 16.0, 2.0, 0.25, 100.0, 625.0, 3.0, 0.5, 81.0, 1e10, 1e-10, 12345.678, 7.0]]
SRC[13] = 0x80000000
OLD = [0xA5000000 + i for i in range(16)]
def sqrt32(bits):
    if bits & 0x7F800000 == 0x7F800000 and bits & 0x007FFFFF: return bits | 0x00400000
    if bits & 0x80000000 and bits & 0x7FFFFFFF: return 0xFFC00000
    return f32(math.sqrt(struct.unpack("<f", struct.pack("<I", bits))[0]))
def model(src, old, mask, z):
    return pack32([sqrt32(src[i]) if mask >> i & 1 else (0 if z else old[i]) for i in range(16)])
ALL = (1 << 16) - 1
class MaskedReg512DestAbove15SrcLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,225,124,75,81,228],20,('x',4),3),([98,225,124,203,81,228],20,('x',4),11),([98,225,124,73,81,192],16,('x',0),1),([98,65,124,207,81,255],31,('x',15),15),([98,65,124,77,81,201],25,('x',9),5),([98,193,124,202,81,214],18,('x',14),10),([98,193,124,78,81,251],23,('x',11),6),([98,97,124,76,81,218],27,('x',2),4),([98,225,124,75,81,207],17,('x',7),3),([98,65,124,73,81,240],30,('x',8),1),([98,193,124,79,81,221],19,('x',13),7),([98,97,124,74,81,229],28,('x',5),2)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vsqrtps", ("x", a), b, 64, cc, 6))
                base = [98,225,124,75,81,228]
                bad = []
                for idx, val in [(1,0xA1),(1,0xF1),(1,0xE2),(1,0xE0),(1,0xE5),(1,0xE9),(2,0xFC),(2,0x74),(2,0x7D),(2,0x7E),(2,0x75),(3,0x0B),(3,0x2B),(3,0x5B),(3,0x43),(3,0x48),(4,0x50),(4,0x52),(4,0xD6),(5,0xA4),(5,0x64),(5,0x24)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, 0x8001, 0x0F0F, 0xF0F0, 1, 1 << 15, 0x1234]:
                    m = machine(mod, k={3: mask}, zmm={20: pack32(OLD), 4: pack32(SRC)})
                    m.step(dec(mod, [98,225,124,75,81,228]))
                    self.assertEqual(m.zmm[20], model(SRC, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[20], model(SRC, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={3: mask}, zmm={20: pack32(OLD), 4: pack32(SRC)})
                    m.step(dec(mod, [98,225,124,203,81,228]))
                    self.assertEqual(m.zmm[20], model(SRC, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: pack32(OLD), 15: pack32(SRC)})
                m.step(dec(mod, [98,65,124,207,81,255])); self.assertEqual(m.zmm[31], model(SRC, OLD, ALL, 1))
                m = machine(mod, k={1: 0x5555}, zmm={16: pack32(OLD), 0: pack32(SRC)})
                m.step(dec(mod, [98,225,124,73,81,192])); self.assertEqual(m.zmm[16], model(SRC, OLD, 0x5555, 0))
                m = machine(mod, k={5: 0xAAAA}, zmm={25: pack32(OLD), 9: pack32(SRC)})
                m.step(dec(mod, [98,65,124,77,81,201])); self.assertEqual(m.zmm[25], model(SRC, OLD, 0xAAAA, 0))
                m = machine(mod, k={2: ALL}, zmm={18: pack32(OLD), 14: pack32(SRC)})
                m.step(dec(mod, [98,193,124,202,81,214])); self.assertEqual(m.zmm[18], model(SRC, OLD, ALL, 1))
    def test_anchors(self):
        for mod in MODULES:
            special = [f32(4.0), f32(-1.0), 0x7F800000, 0xFF800000, 0x7F800001, 0xFFC12345, 0, 0x80000000] + [f32(9.0)] * 8
            m = machine(mod, k={3: ALL}, zmm={20: pack32(OLD), 4: pack32(special)})
            m.step(dec(mod, [98,225,124,75,81,228]))
            lanes = [(m.zmm[20] >> (32 * i)) & 0xFFFFFFFF for i in range(8)]
            self.assertEqual(lanes, [f32(2.0), 0xFFC00000, 0x7F800000, 0xFFC00000, 0x7FC00001, 0xFFC12345, 0, 0x80000000])
            m = machine(mod, k={3: 0}, zmm={20: pack32(OLD), 4: pack32(SRC)})
            m.step(dec(mod, [98,225,124,75,81,228])); self.assertEqual(m.zmm[20], pack32(OLD))
            m = machine(mod, k={3: 0}, zmm={20: pack32(OLD), 4: pack32(SRC)})
            m.step(dec(mod, [98,225,124,203,81,228])); self.assertEqual(m.zmm[20], 0)
            m = machine(mod, k={3: 1 << 15}, zmm={20: pack32(OLD), 4: pack32(SRC)})
            m.step(dec(mod, [98,225,124,75,81,228]))
            self.assertEqual((m.zmm[20] >> 480) & 0xFFFFFFFF, sqrt32(SRC[15]))
            self.assertEqual(m.zmm[20] & ((1 << 480) - 1), pack32(OLD) & ((1 << 480) - 1))
            m = machine(mod, k={3: 1}, zmm={20: pack32(OLD), 4: pack32(SRC)})
            m.step(dec(mod, [98,225,124,203,81,228]))
            self.assertEqual(m.zmm[20] & 0xFFFFFFFF, f32(0.0)); self.assertEqual(m.zmm[20] >> 32, 0)
if __name__ == "__main__": unittest.main()
