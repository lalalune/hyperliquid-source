import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
import transport_hpack_encode_115  # noqa: E402
import transport_lz4_compress_115  # noqa: E402
MODULES = [staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115, transport_hpack_encode_115, transport_lz4_compress_115]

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

def packq(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out

A = [0x0123456789ABCDEF, 0xF0F0F0F0F0F0F0F0, 0xAAAAAAAAAAAAAAAA, 0x00000000FFFFFFFF]
B = [0xFEDCBA9876543210, 0x0FF00FF00FF00FF0, 0xCCCCCCCCCCCCCCCC, 0xFFFFFFFF00000000]
C = [0x13579BDF2468ACE0, 0x3333333333333333, 0x5555555555555555, 0x0F0F0F0FF0F0F0F0]
def model(a, b, c, mask, z, imm):
    out = []
    for i in range(4):
        if mask >> i & 1:
            lane = 0
            for bit in range(64):
                idx = (((a[i] >> bit) & 1) << 2) | (((b[i] >> bit) & 1) << 1) | ((c[i] >> bit) & 1)
                lane |= ((imm >> idx) & 1) << bit
            out.append(lane)
        elif z: out.append(0)
        else: out.append(a[i])
    return packq(out)

class MaskedReg256DestAbove15Vpternlogq(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE3, 0xE5, 0x2A, 0x25, 0xCC, 0x96], 17, ("x", 4), 3 | 2 << 5 | 0x96 << 9, 7), ([0x62, 0xE3, 0xE5, 0xAA, 0x25, 0xCC, 0x96], 17, ("x", 4), 3 | 2 << 5 | 1 << 8 | 0x96 << 9, 7), ([0x62, 0x23, 0xE5, 0xA7, 0x25, 0xFC, 0xFF], 31, ("x", 20), 19 | 7 << 5 | 1 << 8 | 0xFF << 9, 7), ([0x62, 0xE3, 0xFD, 0x29, 0x25, 0xC0, 0x00], 16, ("x", 0), 0 | 1 << 5, 7), ([0x62, 0xA3, 0xFD, 0x22, 0x25, 0xCA, 0xCA], 17, ("x", 18), 16 | 2 << 5 | 0xCA << 9, 7), ([0x62, 0x43, 0xBD, 0xAD, 0x25, 0xC9, 0x3C], 25, ("x", 9), 8 | 5 << 5 | 1 << 8 | 0x3C << 9, 7), ([0x62, 0x83, 0x9D, 0x22, 0x25, 0xCF, 0x96], 17, ("x", 31), 28 | 2 << 5 | 0x96 << 9, 7), ([0x62, 0x23, 0x85, 0x2B, 0x25, 0xC0, 0x5A], 24, ("x", 16), 15 | 3 << 5 | 0x5A << 9, 7), ([0x62, 0xA3, 0x85, 0x26, 0x25, 0xE1, 0xA5], 20, ("x", 17), 31 | 6 << 5 | 0xA5 << 9, 7), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpternlogq", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE3, 0xE5, 0x2A, 0x25, 0xCC, 0x96]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE2), (1, 0xE1), (1, 0xE0), (1, 0xE7), (1, 0xEB), (2, 0x65), (2, 0xE1), (2, 0xE4), (2, 0xE6), (2, 0xE7), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x28), (4, 0x24), (4, 0x26), (4, 0x00), (4, 0xFF), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in [0x00, 0xFF, 0x96, 0xCA, 0x80, 0xFE, 0x3C, 0xA5, 0x01, 0xE8]:
                    for mask in [0, 0xF, 0xA, 0x5, 0x9, 0x6, 0x8, 0x1, 0xF0]:
                        m = machine(mod, k={2: mask}, ymm={17: packq(A) | (0xFF << 256), 3: packq(B), 4: packq(C)})
                        m.step(dec(mod, [0x62, 0xE3, 0xE5, 0x2A, 0x25, 0xCC, imm]))
                        self.assertEqual(m.zmm[17], model(A, B, C, mask, 0, imm), (hex(imm), hex(mask)))
                        self.assertEqual(m.xmm[17], model(A, B, C, mask, 0, imm) & ((1 << 128) - 1))
                        m = machine(mod, k={2: mask}, ymm={17: packq(A) | (0xFF << 256), 3: packq(B), 4: packq(C)})
                        m.step(dec(mod, [0x62, 0xE3, 0xE5, 0xAA, 0x25, 0xCC, imm]))
                        self.assertEqual(m.zmm[17], model(A, B, C, mask, 1, imm), (hex(imm), hex(mask)))
                # imm 0x96 is A^B^C, 0xCA is A ? B : C, 0x80 is A&B&C
                m = machine(mod, k={2: 0xF}, ymm={17: packq(A), 3: packq(B), 4: packq(C)})
                m.step(dec(mod, [0x62, 0xE3, 0xE5, 0x2A, 0x25, 0xCC, 0x96]))
                self.assertEqual(m.zmm[17], packq(A) ^ packq(B) ^ packq(C))
                m = machine(mod, k={2: 0xF}, ymm={17: packq(A), 3: packq(B), 4: packq(C)})
                m.step(dec(mod, [0x62, 0xE3, 0xE5, 0x2A, 0x25, 0xCC, 0xCA]))
                self.assertEqual(m.zmm[17], (packq(A) & packq(B)) | (~packq(A) & packq(C) & ((1 << 256) - 1)))
                m = machine(mod, k={2: 0xF}, ymm={17: packq(A), 3: packq(B), 4: packq(C)})
                m.step(dec(mod, [0x62, 0xE3, 0xE5, 0x2A, 0x25, 0xCC, 0x80]))
                self.assertEqual(m.zmm[17], packq(A) & packq(B) & packq(C))
                # destination aliasing src1 (B is old dest)
                m = machine(mod, k={2: 0xA}, ymm={17: packq(B), 4: packq(C)})
                m.step(dec(mod, [0x62, 0xE3, 0xF5, 0x22, 0x25, 0xCC, 0x96]))
                self.assertEqual(m.zmm[17], model(B, B, C, 0xA, 0, 0x96))
                # destination aliasing src2 (C is old dest)
                m = machine(mod, k={2: 0x5}, ymm={17: packq(C), 3: packq(B)})
                m.step(dec(mod, [0x62, 0xA3, 0xE5, 0x2A, 0x25, 0xC9, 0xCA]))
                self.assertEqual(m.zmm[17], model(C, B, C, 0x5, 0, 0xCA))
                m = machine(mod, k={5: 0x9}, ymm={25: packq(A), 8: packq(B), 9: packq(C)})
                m.step(dec(mod, [0x62, 0x43, 0xBD, 0xAD, 0x25, 0xC9, 0x3C]))
                self.assertEqual(m.zmm[25], model(A, B, C, 0x9, 1, 0x3C))
if __name__ == "__main__": unittest.main()
