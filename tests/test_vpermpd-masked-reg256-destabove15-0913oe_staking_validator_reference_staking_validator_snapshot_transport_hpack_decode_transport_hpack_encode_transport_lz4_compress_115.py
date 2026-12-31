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
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out

SRC = [0x1111111111111111, 0x2222222222222222, 0x3333333333333333, 0x4444444444444444]
OLD = [0xA000000000000000 + i for i in range(4)]
def model(src, old, mask, z, imm):
    out = []
    for i in range(4):
        if mask >> i & 1: out.append(src[(imm >> (2 * i)) & 3])
        elif z: out.append(0)
        else: out.append(old[i])
    return packq(out)

class MaskedReg256DestAbove15Vpermpd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE3, 0xFD, 0x2A, 0x01, 0xCC, 0x1B], 17, ("x", 4), 2 | 0x1B << 4, 7), ([0x62, 0xA3, 0xFD, 0xAA, 0x01, 0xCC, 0xE4], 17, ("x", 20), 2 | 1 << 3 | 0xE4 << 4, 7), ([0x62, 0x23, 0xFD, 0xAF, 0x01, 0xFB, 0x00], 31, ("x", 19), 7 | 1 << 3, 7), ([0x62, 0xE3, 0xFD, 0x29, 0x01, 0xC0, 0xFF], 16, ("x", 0), 1 | 0xFF << 4, 7), ([0x62, 0xA3, 0xFD, 0x2A, 0x01, 0xC9, 0x1B], 17, ("x", 17), 2 | 0x1B << 4, 7), ([0x62, 0x83, 0xFD, 0x2A, 0x01, 0xCF, 0x1B], 17, ("x", 31), 2 | 0x1B << 4, 7), ([0x62, 0x23, 0xFD, 0x2B, 0x01, 0xC0, 0x39], 24, ("x", 16), 3 | 0x39 << 4, 7), ([0x62, 0x43, 0xFD, 0xAD, 0x01, 0xC9, 0x63], 25, ("x", 9), 5 | 1 << 3 | 0x63 << 4, 7), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpermpd", ("x", a), b, 64, cc, size))
                base = [0x62, 0xE3, 0xFD, 0x2A, 0x01, 0xCC, 0x1B]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE2), (1, 0xE1), (1, 0xE0), (1, 0xE7), (1, 0xEB), (2, 0x7D), (2, 0xED), (2, 0xF5), (2, 0xF9), (2, 0xFC), (2, 0xFE), (2, 0xFF), (3, 0x0A), (3, 0x6A), (3, 0x4A), (3, 0x3A), (3, 0x22), (3, 0x28), (4, 0x00), (4, 0x02), (4, 0x36), (4, 0xFF), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in [0x1B, 0xE4, 0x00, 0xFF, 0x39, 0x63, 0x9C]:
                    for mask in [0, 0xF, 0xA, 0x5, 0x9, 0x6, 0x3, 0xC]:
                        m = machine(mod, k={2: mask}, ymm={17: packq(OLD) | (0xFF << 256), 4: packq(SRC)})
                        m.step(dec(mod, [0x62, 0xE3, 0xFD, 0x2A, 0x01, 0xCC, imm]))
                        self.assertEqual(m.zmm[17], model(SRC, OLD, mask, 0, imm), (hex(imm), hex(mask)))
                        self.assertEqual(m.xmm[17], model(SRC, OLD, mask, 0, imm) & ((1 << 128) - 1))
                        m = machine(mod, k={2: mask}, ymm={17: packq(OLD) | (0xFF << 256), 4: packq(SRC)})
                        m.step(dec(mod, [0x62, 0xE3, 0xFD, 0xAA, 0x01, 0xCC, imm]))
                        self.assertEqual(m.zmm[17], model(SRC, OLD, mask, 1, imm), (hex(imm), hex(mask)))
                m = machine(mod, k={2: 0xF}, ymm={17: packq(OLD), 4: packq(SRC)})
                m.step(dec(mod, [0x62, 0xE3, 0xFD, 0x2A, 0x01, 0xCC, 0x1B]))
                self.assertEqual(m.zmm[17], packq([SRC[3], SRC[2], SRC[1], SRC[0]]))
                # destination aliasing source: source/old read before write
                m = machine(mod, k={2: 0xA}, ymm={17: packq(SRC)})
                m.step(dec(mod, [0x62, 0xA3, 0xFD, 0x2A, 0x01, 0xC9, 0x1B]))
                self.assertEqual(m.zmm[17], model(SRC, SRC, 0xA, 0, 0x1B))
                m = machine(mod, k={5: 0x9}, ymm={25: packq(OLD), 9: packq(SRC)})
                m.step(dec(mod, [0x62, 0x43, 0xFD, 0xAD, 0x01, 0xC9, 0x63]))
                self.assertEqual(m.zmm[25], model(SRC, OLD, 0x9, 1, 0x63))
if __name__ == "__main__": unittest.main()
