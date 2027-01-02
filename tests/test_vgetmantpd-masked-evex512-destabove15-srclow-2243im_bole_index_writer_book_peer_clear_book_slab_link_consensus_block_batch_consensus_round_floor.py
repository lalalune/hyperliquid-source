import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import bole_index_writer_115  # noqa: E402
import book_peer_clear_115  # noqa: E402
import book_slab_link_115  # noqa: E402
import consensus_block_batch_115  # noqa: E402
import consensus_round_floor_115  # noqa: E402
MODULES = [bole_index_writer_115, book_peer_clear_115, book_slab_link_115, consensus_block_batch_115, consensus_round_floor_115]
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
def getmant(x, imm):
    sign, exp, frac = x >> 63, (x >> 52) & 0x7FF, x & ((1 << 52) - 1)
    if exp == 0x7FF and frac: return x | 0x0008000000000000
    sc, interv = (imm >> 2) & 3, imm & 3
    if sign and sc >= 2 and (exp or frac): return 0xFFF8000000000000
    if exp == 0x7FF or (exp == 0 and frac == 0):
        out_exp, out_frac = 1023, 0
    else:
        if exp == 0:
            h = frac.bit_length() - 1; e = h - 1074
            out_frac = ((frac - (1 << h)) << (52 - h)) & ((1 << 52) - 1)
            ge = frac * 2 >= 3 << h
        else:
            e = exp - 1023; out_frac = frac; ge = frac >> 51 & 1
        kk = -1 if interv == 2 or (interv == 1 and e & 1) or (interv == 3 and ge) else 0
        out_exp = 1023 + kk
    return (sign if sc in (0, 2) else 0) << 63 | out_exp << 52 | out_frac
SRC = [dbits(v) for v in [1.5, -2.0, 0.75, 3.0, -0.125, 100.0, 1.25, -7.5]]
OLD = [0x3FF0000000000000 + i for i in range(8)]
def model(src, old, mask, z, imm):
    return pack64([getmant(src[i], imm) if mask >> i & 1 else (0 if z else old[i]) for i in range(8)])
ALL = (1 << 8) - 1
BASE = [98, 227, 253, 75, 38, 228, 27]
BASEZ = [98, 227, 253, 203, 38, 228, 0]
def raw_imm(imm, z=0): return [98, 227, 253, 75, 38, 228, 0][:-1] + [imm] if not z else [98, 227, 253, 203, 38, 228, 0][:-1] + [imm]
class MaskedReg512DestAbove15SrcLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 227, 253, 75, 38, 228, 27],20,('x',4),435), ([98, 227, 253, 203, 38, 228, 0],20,('x',4),11), ([98, 227, 253, 73, 38, 192, 3],16,('x',0),49), ([98, 67, 253, 207, 38, 255, 255],31,('x',15),4095), ([98, 67, 253, 77, 38, 201, 2],25,('x',9),37), ([98, 195, 253, 202, 38, 214, 7],18,('x',14),122), ([98, 227, 253, 78, 38, 207, 64],17,('x',7),1030), ([98, 67, 253, 73, 38, 240, 12],30,('x',8),193), ([98, 195, 253, 204, 38, 221, 9],19,('x',13),156), ([98, 99, 253, 74, 38, 229, 15],28,('x',5),242), ([98, 195, 253, 79, 38, 251, 5],23,('x',11),87), ([98, 99, 253, 203, 38, 218, 10],27,('x',2),171)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vgetmantpd", ("x", a), b, 64, cc, 7))
                bad = []
                for idx, val in [(1,0xA3),(1,0xF3),(1,0xE2),(1,0xE1),(1,0xE0),(2,0xFC),(2,0xFE),(2,0xFF),(2,0x7D),(2,0xF5),(2,0xED),(3,0x48),(3,0x08),(3,0x28),(3,0x68),(3,0x58),(3,0x43),(4,0x25),(4,0x27),(5,0x64),(5,0x24),(5,0xA4)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in [0,1,2,3,4,5,6,7,8,9,0x0c,0x0f,0x1b,0x40,0xff]:
                    for mask in [0, ALL, 0xAA, 0x55, 0x81, 0x0F, 1, 1 << 7]:
                        m = machine(mod, k={3: mask}, zmm={20: pack64(OLD), 4: pack64(SRC)})
                        m.step(dec(mod, raw_imm(imm)))
                        self.assertEqual(m.zmm[20], model(SRC, OLD, mask, 0, imm), (imm, hex(mask)))
                        self.assertEqual(m.xmm[20], model(SRC, OLD, mask, 0, imm) & ((1 << 128) - 1))
                        m = machine(mod, k={3: mask}, zmm={20: pack64(OLD), 4: pack64(SRC)})
                        m.step(dec(mod, raw_imm(imm, 1)))
                        self.assertEqual(m.zmm[20], model(SRC, OLD, mask, 1, imm), (imm, hex(mask)))
                m = machine(mod, k={7: ALL}, zmm={31: pack64(OLD), 15: pack64(SRC)})
                m.step(dec(mod, [98, 67, 253, 207, 38, 255, 255])); self.assertEqual(m.zmm[31], model(SRC, OLD, ALL, 1, 255))
                m = machine(mod, k={1: 0x55}, zmm={16: pack64(OLD), 0: pack64(SRC)})
                m.step(dec(mod, [98, 227, 253, 73, 38, 192, 3])); self.assertEqual(m.zmm[16], model(SRC, OLD, 0x55, 0, 3))
    def test_specials_and_anchors(self):
        special = [0x0000000000000000,0x8000000000000000,0x7FF0000000000000,0xFFF0000000000000,0xBFF0000000000000,0x7FF8000000000000,0x7FF0000000000001,0x0000000000000001]
        for mod in MODULES:
            for imm in [0,1,2,3,4,8,0x0c,0x0f]:
                m = machine(mod, k={3: ALL}, zmm={20: pack64(OLD), 4: pack64(special)})
                m.step(dec(mod, raw_imm(imm))); self.assertEqual(m.zmm[20], model(special, OLD, ALL, 0, imm), imm)
            m = machine(mod, k={3: ALL}, zmm={20: pack64(OLD), 4: pack64(special)})
            m.step(dec(mod, raw_imm(0)))
            lanes = [(m.zmm[20] >> (64 * i)) & 0xFFFFFFFFFFFFFFFF for i in range(8)]
            self.assertEqual(lanes[0], dbits(1.0)); self.assertEqual(lanes[1], dbits(-1.0))
            self.assertEqual(lanes[2], dbits(1.0)); self.assertEqual(lanes[3], dbits(-1.0))
            self.assertEqual(lanes[4], dbits(-1.0)); self.assertEqual(lanes[6], 0x7FF8000000000001)
            self.assertEqual(lanes[7], dbits(1.0))
            # anchors: 1.5 imm0 -> 1.5, imm2/3 -> 0.75; 1.25 imm3 -> 1.25
            src = [dbits(v) for v in [1.5,1.25,2.0,-2.0,0.5,3.0,1.0,6.0]]
            for imm, want in [(0,[1.5,1.25,1.0,-1.0,1.0,1.5,1.0,1.5]),(2,[0.75,0.625,0.5,-0.5,0.5,0.75,0.5,0.75]),(3,[0.75,1.25,1.0,-1.0,1.0,0.75,1.0,0.75]),(1,[1.5,1.25,0.5,-0.5,0.5,0.75,1.0,1.5])]:
                m = machine(mod, k={3: ALL}, zmm={20: pack64(OLD), 4: pack64(src)})
                m.step(dec(mod, raw_imm(imm)))
                self.assertEqual(m.zmm[20], pack64([dbits(v) for v in want]), imm)
            # sign control: imm 0x0c (sc=3) negative nonzero -> indefinite QNaN
            m = machine(mod, k={3: ALL}, zmm={20: pack64(OLD), 4: pack64(src)})
            m.step(dec(mod, raw_imm(0x0c)))
            self.assertEqual((m.zmm[20] >> 192) & 0xFFFFFFFFFFFFFFFF, 0xFFF8000000000000)
            m = machine(mod, k={3: 0}, zmm={20: pack64(OLD), 4: pack64(SRC)})
            m.step(dec(mod, BASE)); self.assertEqual(m.zmm[20], pack64(OLD))
            m = machine(mod, k={3: 0}, zmm={20: pack64(OLD), 4: pack64(SRC)})
            m.step(dec(mod, BASEZ)); self.assertEqual(m.zmm[20], 0)
if __name__ == "__main__": unittest.main()
