import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
import transport_hpack_encode_115  # noqa: E402
MODULES = [staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115, transport_hpack_encode_115]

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

IDX = [0x3FF0000000000000, 0x4000000000000000, 0xBFF0000000000000, 0x7FF0000000000000]
TABLE = [0xA0A0A0A0A0A0A0A0, 0xB1B1B1B1B1B1B1B1, 0xC2C2C2C2C2C2C2C2, 0xD3D3D3D3D3D3D3D3]
OLD = [0x9000000000000000 + i for i in range(4)]
def model(idx, table, old, mask, z, imm):
    out = [0] * 4
    for lane in range(2):
        base = lane * 2
        sel = [(idx, imm & 1), (table, imm >> 1 & 1)]
        for j, (src, s) in enumerate(sel):
            i = base + j
            if mask >> i & 1: out[i] = src[base + s]
            elif z: out[i] = 0
            else: out[i] = old[i]
    return packq(out)

class MaskedReg256DestAbove15Vshufpd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE1, 0xE5, 0x2A, 0xC6, 0xCC, 0x1B], 17, ("x", 4), 3 | 2 << 5 | 0x1B << 9, 7), ([0x62, 0x21, 0xE5, 0xA7, 0xC6, 0xFC, 0x4E], 31, ("x", 20), 19 | 7 << 5 | 1 << 8 | 0x4E << 9, 7), ([0x62, 0xE1, 0xFD, 0x29, 0xC6, 0xC0, 0x00], 16, ("x", 0), 0 | 1 << 5, 7), ([0x62, 0xE1, 0xE5, 0xAA, 0xC6, 0xCC, 0xE4], 17, ("x", 4), 3 | 2 << 5 | 1 << 8 | 0xE4 << 9, 7), ([0x62, 0x81, 0x9D, 0x22, 0xC6, 0xCF, 0x93], 17, ("x", 31), 28 | 2 << 5 | 0x93 << 9, 7), ([0x62, 0x21, 0x85, 0x2B, 0xC6, 0xC0, 0x6C], 24, ("x", 16), 15 | 3 << 5 | 0x6C << 9, 7), ([0x62, 0x41, 0xBD, 0xAD, 0xC6, 0xC9, 0xD2], 25, ("x", 9), 8 | 5 << 5 | 1 << 8 | 0xD2 << 9, 7), ([0x62, 0xA1, 0x85, 0x26, 0xC6, 0xE1, 0x39], 20, ("x", 17), 31 | 6 << 5 | 0x39 << 9, 7), ([0x62, 0xA1, 0xFD, 0x22, 0xC6, 0xCA, 0x1B], 17, ("x", 18), 16 | 2 << 5 | 0x1B << 9, 7), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vshufpd", ("x", a), b, 64, cc, size))
                base = [0x62, 0xE1, 0xE5, 0x2A, 0xC6, 0xCC, 0x1B]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE3), (1, 0xE0), (1, 0xE5), (1, 0xE9), (2, 0x64), (2, 0xE4), (2, 0x65), (2, 0xE6), (2, 0xE7), (2, 0xE1), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x28), (4, 0xC5), (4, 0xC7), (4, 0x00), (4, 0xFF), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in [0x00, 0x1B, 0xE4, 0x4E, 0xFF, 0x93, 0x6C, 0xD2, 0x39]:
                    for mask in [0, 0xF, 0xA, 0x5, 0x9, 0x3, 0xC, 0x6]:
                        m = machine(mod, k={2: mask}, ymm={17: packq(OLD) | (0xFF << 256), 3: packq(IDX), 4: packq(TABLE)})
                        m.step(dec(mod, [0x62, 0xE1, 0xE5, 0x2A, 0xC6, 0xCC, imm]))
                        self.assertEqual(m.zmm[17], model(IDX, TABLE, OLD, mask, 0, imm), (hex(imm), hex(mask)))
                        self.assertEqual(m.xmm[17], model(IDX, TABLE, OLD, mask, 0, imm) & ((1 << 128) - 1), (hex(imm), hex(mask)))
                        m = machine(mod, k={2: mask}, ymm={17: packq(OLD) | (0xFF << 256), 3: packq(IDX), 4: packq(TABLE)})
                        m.step(dec(mod, [0x62, 0xE1, 0xE5, 0xAA, 0xC6, 0xCC, imm]))
                        self.assertEqual(m.zmm[17], model(IDX, TABLE, OLD, mask, 1, imm), (hex(imm), hex(mask)))
                # imm 0x1B low bits 11: low lane IDX[1],TABLE[1]; high lane IDX[3],TABLE[3] (upper imm8 bits ignored)
                m = machine(mod, k={2: 0xF}, ymm={17: packq(OLD), 3: packq(IDX), 4: packq(TABLE)})
                m.step(dec(mod, [0x62, 0xE1, 0xE5, 0x2A, 0xC6, 0xCC, 0x1B]))
                self.assertEqual(m.zmm[17], packq([IDX[1], TABLE[1], IDX[3], TABLE[3]]))
                # destination aliasing src1
                m = machine(mod, k={2: 0xA}, ymm={17: packq(IDX), 4: packq(TABLE)})
                m.step(dec(mod, [0x62, 0xE1, 0xF5, 0x22, 0xC6, 0xCC, 0x1B]))
                self.assertEqual(m.zmm[17], model(IDX, TABLE, IDX, 0xA, 0, 0x1B))
                # destination aliasing src2
                m = machine(mod, k={2: 0x5}, ymm={17: packq(TABLE), 3: packq(IDX)})
                m.step(dec(mod, [0x62, 0xA1, 0xE5, 0x2A, 0xC6, 0xC9, 0x1B]))
                self.assertEqual(m.zmm[17], model(IDX, TABLE, TABLE, 0x5, 0, 0x1B))
                m = machine(mod, k={5: 0x9}, ymm={25: packq(OLD), 8: packq(IDX), 9: packq(TABLE)})
                m.step(dec(mod, [0x62, 0x41, 0xBD, 0xAD, 0xC6, 0xC9, 0xD2]))
                self.assertEqual(m.zmm[25], model(IDX, TABLE, OLD, 0x9, 1, 0xD2))
if __name__ == "__main__": unittest.main()
