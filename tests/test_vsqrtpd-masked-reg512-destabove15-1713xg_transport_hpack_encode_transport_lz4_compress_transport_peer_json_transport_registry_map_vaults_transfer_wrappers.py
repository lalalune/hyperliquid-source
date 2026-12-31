import math, struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import transport_hpack_encode_115  # noqa: E402
import transport_lz4_compress_115  # noqa: E402
import transport_peer_json_115  # noqa: E402
import transport_registry_map_115  # noqa: E402
import vaults_transfer_wrappers_115  # noqa: E402
MODULES = [transport_hpack_encode_115, transport_lz4_compress_115, transport_peer_json_115, transport_registry_map_115, vaults_transfer_wrappers_115]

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

def bits(v): return struct.unpack("<Q", struct.pack("<d", v))[0]
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out
SRC = [bits(v) for v in (0.0, 1.0, 4.0, 2.0, -1.0, -0.0, float("inf"), 1e300)]
SRC2 = [0x7FF0000000000001, 0xFFF8000000000000, bits(9.0), bits(0.25),
        bits(3.0), bits(1e-300), bits(123456789.0), bits(0.5)]
OLD = [bits(v) for v in (11.0, 12.0, 13.0, 14.0, 15.0, 16.0, 17.0, 18.0)]
def sqrt_lane(b):
    v = struct.unpack("<d", struct.pack("<Q", b))[0]
    if (b >> 52) & 0x7FF == 0x7FF and b & ((1 << 52) - 1):
        return b | (1 << 51)
    if v < 0: return 0xFFF8000000000000
    return bits(math.sqrt(v))
def model(src, old, mask, z):
    return pack([sqrt_lane(src[l]) if mask >> l & 1 else (0 if z else old[l])
                 for l in range(8)])

class MaskedReg512DestAbove15Vsqrtpd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [([0x62,0xE1,0xFD,0x4A,0x51,0xCC],17,("x",4),2,6),
                         ([0x62,0xE1,0xFD,0xCA,0x51,0xCC],17,("x",4),10,6),
                         ([0x62,0x21,0xFD,0xCF,0x51,0xFC],31,("x",20),15,6),
                         ([0x62,0xE1,0xFD,0x49,0x51,0xC0],16,("x",0),1,6),
                         ([0x62,0x81,0xFD,0x4A,0x51,0xCF],17,("x",31),2,6),
                         ([0x62,0x21,0xFD,0x4B,0x51,0xC0],24,("x",16),3,6),
                         ([0x62,0xA1,0xFD,0x4A,0x51,0xC9],17,("x",17),2,6),
                         ([0x62,0x41,0xFD,0xCD,0x51,0xC9],25,("x",9),13,6),
                         ([0x62,0xA1,0xFD,0x4A,0x51,0xE1],20,("x",17),2,6)]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vsqrtpd", ("x", a), b, 64, cc, size))
                base = [0x62,0xE1,0xFD,0x4A,0x51,0xCC]
                bad = []
                for idx, val in [(1,0xF1),(1,0xE0),(1,0xE2),(1,0xE3),
                                 (2,0x7D),(2,0xED),(2,0xF9),(2,0xFC),(2,0xFE),(2,0xFF),
                                 (3,0x0A),(3,0x2A),(3,0x6A),(3,0x5A),(3,0x42),(3,0x48),
                                 (4,0x50),(4,0x52),(4,0x00),(4,0xFF),
                                 (5,0x4C),(5,0x0C),(5,0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for src in (SRC, SRC2):
                    for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0x3C, 0x1FF, 0xFFFFFFFF]:
                        m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 4: pack(src)})
                        m.step(dec(mod, [0x62,0xE1,0xFD,0x4A,0x51,0xCC]))
                        self.assertEqual(m.zmm[17], model(src, OLD, mask, 0), hex(mask))
                        self.assertEqual(m.xmm[17], model(src, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                        m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 4: pack(src)})
                        m.step(dec(mod, [0x62,0xE1,0xFD,0xCA,0x51,0xCC]))
                        self.assertEqual(m.zmm[17], model(src, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xB0}, zmm={17: pack(SRC)})
                m.step(dec(mod, [0x62,0xA1,0xFD,0x4A,0x51,0xC9]))
                self.assertEqual(m.zmm[17], model(SRC, SRC, 0xB0, 0))
                m = machine(mod, k={5: 0xC3}, zmm={25: pack(OLD), 9: pack(SRC2)})
                m.step(dec(mod, [0x62,0x41,0xFD,0xCD,0x51,0xC9]))
                self.assertEqual(m.zmm[25], model(SRC2, OLD, 0xC3, 1))
if __name__ == "__main__": unittest.main()
