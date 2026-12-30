import struct, sys, unittest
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

def machine(mod, k=None, xmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (xmm or {}).items(): m.xmm[i] = v
    for i, v in (k or {}).items(): m.k[i] = v
    return m

def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out

SRC1 = [0xFFFFFFFFFFFFFFFF, 7, 0x8000000000000000, 0]
SRC2 = [1, 7, 0x7FFFFFFFFFFFFFFF, 0]

def model(s1, s2, imm, mask):
    pred = imm & 7
    result = 0
    for i, (a, b) in enumerate(zip(s1, s2)):
        if mask >> i & 1:
            hit = (a == b, a < b, a <= b, False, a != b, a >= b, a > b, True)[pred]
            if hit: result |= 1 << i
    return result

class MaskedRegSrc1Above15Vpcmpuq256(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xF3, 0xF5, 0x23, 0x1E, 0xD4, 0x05], 2, ("x", 4), 17 | 3 << 5 | 5 << 8, 7), ([0x62, 0xF3, 0xFD, 0x21, 0x1E, 0xC0, 0x00], 0, ("x", 0), 16 | 1 << 5, 7), ([0x62, 0x93, 0x85, 0x27, 0x1E, 0xFF, 0x07], 7, ("x", 31), 31 | 7 << 5 | 7 << 8, 7), ([0x62, 0xB3, 0xDD, 0x22, 0x1E, 0xC9, 0x01], 1, ("x", 17), 20 | 2 << 5 | 1 << 8, 7), ([0x62, 0xD3, 0x9D, 0x26, 0x1E, 0xE9, 0x02], 5, ("x", 9), 28 | 6 << 5 | 2 << 8, 7), ([0x62, 0x93, 0xED, 0x24, 0x1E, 0xD8, 0x06], 3, ("x", 24), 18 | 4 << 5 | 6 << 8, 7), ([0x62, 0xD3, 0xB5, 0x25, 0x1E, 0xE0, 0x03], 4, ("x", 8), 25 | 5 << 5 | 3 << 8, 7), ([0x62, 0xB3, 0xE5, 0x22, 0x1E, 0xF0, 0x04], 6, ("x", 16), 19 | 2 << 5 | 4 << 8, 7), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpcmpuq", ("k", a), b, 32, cc, size))
                base = [0x62, 0xF3, 0xF5, 0x23, 0x1E, 0xD4, 0x05]
                bad = []
                for idx, val in [(1, 0x73), (1, 0xE3), (1, 0xF2), (1, 0xF7), (1, 0xFB), (2, 0x75), (2, 0xF1), (2, 0xF4), (2, 0xF6), (2, 0xF7), (3, 0xA3), (3, 0x03), (3, 0x43), (3, 0x63), (3, 0x33), (3, 0x2B), (3, 0x20), (4, 0x1D), (4, 0x1F), (4, 0xFF), (5, 0x94), (5, 0x54), (5, 0x14)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in list(range(8)) + [9, 0xFF, 0x40, 0x83]:
                    for mask in [0, 1, 0xA, 0x5, 0xF, 0xFF]:
                        m = machine(mod, k={2: 0xFFFF, 3: mask}, xmm={17: pack(SRC1), 4: pack(SRC2)})
                        m.step(dec(mod, [0x62, 0xF3, 0xF5, 0x23, 0x1E, 0xD4, imm]))
                        self.assertEqual(m.k[2], model(SRC1, SRC2, imm, mask), (imm, mask))
                # dest k aliases writemask k3, read before write
                m = machine(mod, k={3: 0xA}, xmm={17: pack(SRC1), 4: pack(SRC2)})
                m.step(dec(mod, [0x62, 0xF3, 0xF5, 0x23, 0x1E, 0xDC, 0x00]))
                self.assertEqual(m.k[3], model(SRC1, SRC2, 0, 0xA))
                # src1 aliases src2 (ymm17 both), eq under full mask
                m = machine(mod, k={3: 0xF}, xmm={17: pack(SRC1)})
                m.step(dec(mod, [0x62, 0xB3, 0xF5, 0x23, 0x1E, 0xD1, 0x00]))
                self.assertEqual(m.k[2], 0xF)
                # high regs k7{k7}, ymm31, ymm31, imm7 true
                m = machine(mod, k={7: 0x5}, xmm={31: pack(SRC1)})
                m.step(dec(mod, [0x62, 0x93, 0x85, 0x27, 0x1E, 0xFF, 0x07]))
                self.assertEqual(m.k[7], model(SRC1, SRC1, 7, 0x5))
if __name__ == "__main__": unittest.main()
