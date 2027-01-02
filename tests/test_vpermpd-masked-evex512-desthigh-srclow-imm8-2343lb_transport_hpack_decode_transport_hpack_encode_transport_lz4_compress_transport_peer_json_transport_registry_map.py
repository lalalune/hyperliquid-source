import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import transport_hpack_decode_115  # noqa: E402
import transport_hpack_encode_115  # noqa: E402
import transport_lz4_compress_115  # noqa: E402
import transport_peer_json_115  # noqa: E402
import transport_registry_map_115  # noqa: E402
MODULES = [transport_hpack_decode_115, transport_hpack_encode_115, transport_lz4_compress_115, transport_peer_json_115, transport_registry_map_115]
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
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out
SRC = [0x3FF0000000000000 + i for i in range(8)]
OLD = [0xBFF0000000000000 + 0x10 * i for i in range(8)]
def model(mask, z, imm):
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append(SRC[(lane & 4) | (imm >> (2 * (lane & 3)) & 3)])
        else: out.append(0 if z else OLD[lane])
    return pack(out)
BASE = [98, 227, 253, 75, 1, 228, 27]
class MaskedReg512DestHighSrcLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 227, 253, 75, 1, 228, 27],('x',20),('x',4),435), ([98, 227, 253, 203, 1, 228, 27],('x',20),('x',4),443), ([98, 227, 253, 73, 1, 192, 0],('x',16),('x',0),1), ([98, 67, 253, 207, 1, 255, 228],('x',31),('x',15),3663), ([98, 67, 253, 74, 1, 192, 85],('x',24),('x',8),1362), ([98, 227, 253, 73, 1, 255, 255],('x',23),('x',7),4081), ([98, 195, 253, 205, 1, 201, 166],('x',17),('x',9),2669), ([98, 99, 253, 78, 1, 227, 78],('x',28),('x',3),1254), ([98, 195, 253, 202, 1, 238, 177],('x',21),('x',14),2842), ([98, 99, 253, 76, 1, 246, 0],('x',30),('x',6),4), ([98, 195, 253, 207, 1, 219, 228],('x',19),('x',11),3663), ([98, 99, 253, 75, 1, 209, 27],('x',26),('x',1),435)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermpd", a, b, 8, cc, 7))
                bad = []
                for idx, val in [(1,0xA3),(1,0xE2),(1,0xF3),(1,0xE7),(1,0xEB),(2,0x7D),(2,0xF5),(2,0xED),(2,0xFC),(2,0xFE),(2,0xDD),(3,0x58),(3,0x08),(3,0x68),(3,0x40),(3,0x41),(4,0x00),(4,0x02),(4,0x36),(5,0xA4),(5,0x64),(5,0x24)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in [0, 255, 0x1B, 0xE4, 0x55, 0xA6, 0x4E, 0xB1]:
                    for mask in [0, 255, 0x5A, 0x81, 0x3C]:
                        for z in [0, 1]:
                            m = machine(mod, k={3: mask}, zmm={20: pack(OLD), 4: pack(SRC)})
                            m.step(dec(mod, [98, 227, 253, 72 + 3 + 128 * z, 1, 228, imm]))
                            self.assertEqual(m.zmm[20], model(mask, z, imm), (hex(imm), hex(mask), z))
                            self.assertEqual(m.xmm[20], m.zmm[20] & ((1 << 128) - 1))
                m = machine(mod, k={7: 255}, zmm={31: pack(OLD), 15: pack(SRC)})
                m.step(dec(mod, [98, 67, 253, 207, 1, 255, 228])); self.assertEqual(m.zmm[31], model(255, 1, 228))
                m = machine(mod, k={1: 255}, zmm={16: pack(OLD), 0: pack(SRC)})
                m.step(dec(mod, [98, 227, 253, 73, 1, 192, 0])); self.assertEqual(m.zmm[16], model(255, 0, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: 255}, zmm={20: pack(OLD), 4: pack(SRC)})
            m.step(dec(mod, [98, 227, 253, 75, 1, 228, 0xE4])); self.assertEqual(m.zmm[20], pack(SRC))
            m = machine(mod, k={3: 255}, zmm={20: pack(OLD), 4: pack(SRC)})
            m.step(dec(mod, [98, 227, 253, 75, 1, 228, 0x1B]))
            self.assertEqual(m.zmm[20], pack([SRC[3], SRC[2], SRC[1], SRC[0], SRC[7], SRC[6], SRC[5], SRC[4]]))
            m = machine(mod, k={3: 0}, zmm={20: pack(OLD), 4: pack(SRC)})
            m.step(dec(mod, [98, 227, 253, 75, 1, 228, 0x1B])); self.assertEqual(m.zmm[20], pack(OLD))
            m = machine(mod, k={3: 0}, zmm={20: pack(OLD), 4: pack(SRC)})
            m.step(dec(mod, [98, 227, 253, 203, 1, 228, 0x1B])); self.assertEqual(m.zmm[20], 0)
            m = machine(mod, k={3: 128}, zmm={20: pack(OLD), 4: pack(SRC)})
            m.step(dec(mod, [98, 227, 253, 75, 1, 228, 0]))
            self.assertEqual(m.zmm[20], pack(OLD[:7] + [SRC[4]]))
if __name__ == "__main__": unittest.main()
