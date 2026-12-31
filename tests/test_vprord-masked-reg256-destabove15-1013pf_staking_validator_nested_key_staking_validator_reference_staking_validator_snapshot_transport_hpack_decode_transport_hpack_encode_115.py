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

def packd(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out

SRC = [0x80000001, 0x12345678, 0xDEADBEEF, 0x00000001, 0xFFFFFFFF, 0x40000000, 0x0F0F0F0F, 0xA5A5A5A5]
OLD = [0xB0000000 + i for i in range(8)]
def ror(v, c):
    c &= 31
    return v if c == 0 else ((v >> c) | (v << (32 - c))) & 0xFFFFFFFF
def model(src, old, mask, z, imm):
    out = []
    for i in range(8):
        if mask >> i & 1: out.append(ror(src[i], imm))
        elif z: out.append(0)
        else: out.append(old[i])
    return packd(out)

class MaskedReg256DestAbove15Vprord(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xF1, 0x75, 0x22, 0x72, 0xC4, 0x05], 17, ("x", 4), 2 | 5 << 4, 7), ([0x62, 0xB1, 0x75, 0xA2, 0x72, 0xC4, 0x1F], 17, ("x", 20), 2 | 1 << 3 | 0x1F << 4, 7), ([0x62, 0xB1, 0x05, 0xA7, 0x72, 0xC3, 0x00], 31, ("x", 19), 7 | 1 << 3, 7), ([0x62, 0xF1, 0x7D, 0x21, 0x72, 0xC0, 0x20], 16, ("x", 0), 1 | 0x20 << 4, 7), ([0x62, 0xB1, 0x75, 0x22, 0x72, 0xC1, 0x07], 17, ("x", 17), 2 | 7 << 4, 7), ([0x62, 0x91, 0x75, 0x22, 0x72, 0xC7, 0x05], 17, ("x", 31), 2 | 5 << 4, 7), ([0x62, 0xB1, 0x3D, 0x23, 0x72, 0xC0, 0x01], 24, ("x", 16), 3 | 1 << 4, 7), ([0x62, 0xD1, 0x35, 0xA5, 0x72, 0xC1, 0x0D], 25, ("x", 9), 5 | 1 << 3 | 0x0D << 4, 7), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vprord", ("x", a), b, 32, cc, size))
                base = [0x62, 0xF1, 0x75, 0x22, 0x72, 0xC4, 0x05]
                bad = []
                for idx, val in [(1, 0x71), (1, 0xE1), (1, 0xF0), (1, 0xF2), (1, 0xF3), (1, 0xF5), (1, 0xF9), (2, 0xF5), (2, 0x71), (2, 0x74), (2, 0x76), (3, 0x02), (3, 0x62), (3, 0x42), (3, 0x32), (3, 0x20), (3, 0x2A), (4, 0x00), (4, 0x71), (4, 0x73), (4, 0xFF), (5, 0xCC), (5, 0xDC), (5, 0xEC), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in [0, 1, 5, 13, 31, 32, 33, 0xFF]:
                    for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0x3C]:
                        m = machine(mod, k={2: mask}, ymm={17: packd(OLD) | (0xFF << 256), 4: packd(SRC)})
                        m.step(dec(mod, [0x62, 0xF1, 0x75, 0x22, 0x72, 0xC4, imm]))
                        self.assertEqual(m.zmm[17], model(SRC, OLD, mask, 0, imm), (hex(imm), hex(mask)))
                        self.assertEqual(m.xmm[17], model(SRC, OLD, mask, 0, imm) & ((1 << 128) - 1))
                        m = machine(mod, k={2: mask}, ymm={17: packd(OLD) | (0xFF << 256), 4: packd(SRC)})
                        m.step(dec(mod, [0x62, 0xF1, 0x75, 0xA2, 0x72, 0xC4, imm]))
                        self.assertEqual(m.zmm[17], model(SRC, OLD, mask, 1, imm), (hex(imm), hex(mask)))
                m = machine(mod, k={2: 0xFF}, ymm={17: packd(OLD), 4: packd(SRC)})
                m.step(dec(mod, [0x62, 0xF1, 0x75, 0x22, 0x72, 0xC4, 1]))
                self.assertEqual(m.zmm[17] & 0xFFFFFFFF, 0xC0000000)
                # destination aliasing source: source/old read before write
                m = machine(mod, k={2: 0xAA}, ymm={17: packd(SRC)})
                m.step(dec(mod, [0x62, 0xB1, 0x75, 0x22, 0x72, 0xC1, 7]))
                self.assertEqual(m.zmm[17], model(SRC, SRC, 0xAA, 0, 7))
                m = machine(mod, k={5: 0x81}, ymm={25: packd(OLD), 9: packd(SRC)})
                m.step(dec(mod, [0x62, 0xD1, 0x35, 0xA5, 0x72, 0xC1, 13]))
                self.assertEqual(m.zmm[25], model(SRC, OLD, 0x81, 1, 13))
if __name__ == "__main__": unittest.main()
