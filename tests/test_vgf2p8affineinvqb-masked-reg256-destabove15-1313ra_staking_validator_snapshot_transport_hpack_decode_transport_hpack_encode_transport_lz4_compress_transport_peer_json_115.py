import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
import transport_hpack_encode_115  # noqa: E402
import transport_lz4_compress_115  # noqa: E402
import transport_peer_json_115  # noqa: E402
MODULES = [staking_validator_snapshot115, transport_hpack_decode_115, transport_hpack_encode_115, transport_lz4_compress_115, transport_peer_json_115]

class FakeMemory:
    def __init__(self): self.mem = {}
    def write(self, addr, count, value):
        for i in range(count): self.mem[addr + i] = (value >> (8 * i)) & 0xFF
    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0) for i in range(count)), "little")

def dec(mod, raw):
    data = bytes(raw).ljust(16, bytes([0x90]))
    return mod.decode(lambda va, n: data[va:va + n], 0)

def machine(mod, k=None, ymm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (ymm or {}).items():
        m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    return m

def packb(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out

S1 = [0x00, 0x01, 0x02, 0x53, 0xFF, 0x80, 0x7F, 0xA5, 0x5A, 0xC3, 0x3C, 0x96, 0x69, 0xF0, 0x0F, 0xAA, 0x55, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF1, 0xE2, 0xD3, 0xC4, 0xB5, 0xA6, 0x97, 0x88]
# AES affine matrix rows repeated per qword plus varied qwords
S2 = [0xF1, 0xE3, 0xC7, 0x8F, 0x1F, 0x3E, 0x7C, 0xF8, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0xFF, 0x00, 0xAA, 0x55, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0, 0x0F, 0xE1, 0xD2, 0xC3]
OLD = [(0xA0 + 7 * i) & 0xFF for i in range(32)]
def model(s1, s2, old, mask, z, imm):
    out = []
    for lane in range(32):
        if mask >> lane & 1:
            xx = s1[lane]
            if xx:
                def _mul(a, b):
                    prod = 0
                    for i in range(8):
                        if (b >> i) & 1: prod ^= a << i
                    for i in range(14, 7, -1):
                        if (prod >> i) & 1: prod ^= 0x11B << (i - 8)
                    return prod & 0xFF
                inv, base, exp = 1, xx, 254
                while exp:
                    if exp & 1: inv = _mul(inv, base)
                    base = _mul(base, base); exp >>= 1
                xx = inv
            qword = lane // 8
            val = 0
            for bit in range(8):
                rowbits = s2[qword * 8 + 7 - bit]
                parity = bin(rowbits & xx).count("1") & 1
                val |= (parity ^ ((imm >> bit) & 1)) << bit
            out.append(val)
        elif z: out.append(0)
        else: out.append(old[lane])
    return packb(out)

class MaskedReg256DestAbove15Vgf2p8affineinvqb(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE3, 0xD5, 0x2A, 0xCF, 0xCC, 0x63], 17, ("x", 4), 50770, 7), ([0x62, 0xE3, 0xD5, 0xAA, 0xCF, 0xCC, 0x63], 17, ("x", 4), 50778, 7), ([0x62, 0x23, 0xDD, 0xA7, 0xCF, 0xFC, 0xFF], 31, ("x", 20), 130895, 7), ([0x62, 0xE3, 0xFD, 0x29, 0xCF, 0xC0, 0x00], 16, ("x", 0), 1, 7), ([0x62, 0x83, 0xD5, 0x2A, 0xCF, 0xCF, 0x5A], 17, ("x", 31), 46162, 7), ([0x62, 0x23, 0xFD, 0x23, 0xCF, 0xC0, 0x01], 24, ("x", 16), 771, 7), ([0x62, 0x43, 0xB5, 0xAD, 0xCF, 0xC9, 0x07], 25, ("x", 9), 3741, 7), ([0x62, 0xA3, 0xF5, 0x26, 0xCF, 0xE1, 0x63], 20, ("x", 17), 50966, 7), ([0x62, 0xA3, 0xF5, 0x22, 0xCF, 0xC9, 0x03], 17, ("x", 17), 1810, 7), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vgf2p8affineinvqb", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE3, 0xD5, 0x2A, 0xCF, 0xCC, 0x63]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE2), (1, 0xE1), (1, 0xE0), (1, 0xE7), (1, 0xEB), (2, 0x55), (2, 0xD4), (2, 0xD6), (2, 0xD1), (3, 0x28), (3, 0x0A), (3, 0x6A), (3, 0x3A), (4, 0xCE), (4, 0x00), (4, 0xFF), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFFFFFF, 0xAAAAAAAA, 0x55555555, 0x80000001, 0x12345678, 0xF0F0F0F0, 0x0F0F0F0F, 0x1FFFFFFFF]:
                    m = machine(mod, k={2: mask}, ymm={17: packb(OLD) | (0xFF << 256), 5: packb(S1), 4: packb(S2)})
                    m.step(dec(mod, [0x62, 0xE3, 0xD5, 0x2A, 0xCF, 0xCC, 0x63]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0, 0x63), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0, 0x63) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, ymm={17: packb(OLD) | (0xFF << 256), 5: packb(S1), 4: packb(S2)})
                    m.step(dec(mod, [0x62, 0xE3, 0xD5, 0xAA, 0xCF, 0xCC, 0x63]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1, 0x63), hex(mask))
                for imm in [0, 1, 0x63, 0x80, 0xFF]:
                    m = machine(mod, k={2: 0xFFFFFFFF}, ymm={17: packb(OLD), 5: packb(S1), 4: packb(S2)})
                    m.step(dec(mod, [0x62, 0xE3, 0xD5, 0x2A, 0xCF, 0xCC, imm]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, 0xFFFFFFFF, 0, imm), imm)
                m = machine(mod, k={2: 0xA5A5A5A5}, ymm={17: packb(S1)})
                m.step(dec(mod, [0x62, 0xA3, 0xF5, 0x22, 0xCF, 0xC9, 0x03]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xA5A5A5A5, 0, 3))
                m = machine(mod, k={5: 0xC3C3C3C3}, ymm={25: packb(OLD), 9: packb(S2)})
                m.step(dec(mod, [0x62, 0x43, 0xB5, 0xAD, 0xCF, 0xC9, 0x07]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xC3C3C3C3, 1, 7))
if __name__ == "__main__": unittest.main()
