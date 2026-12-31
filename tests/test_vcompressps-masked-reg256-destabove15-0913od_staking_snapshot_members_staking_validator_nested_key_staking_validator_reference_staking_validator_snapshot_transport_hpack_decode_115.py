import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
MODULES = [staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115]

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

SRC = [0x3F800000, 0x40000000, 0x7FC00001, 0x80000000, 0xFF800000, 0x00000001, 0xDEADBEEF, 0x12345678]
OLD = [0xA0000000 + i for i in range(8)]
def model(src, old, mask, z):
    out = [src[i] for i in range(8) if mask >> i & 1]
    while len(out) < 8: out.append(0 if z else old[len(out)])
    return packd(out)

class MaskedReg256DestAbove15Vcompressps(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xB2, 0x7D, 0x2A, 0x8A, 0xE1], 17, ("x", 4), 2, 6), ([0x62, 0x82, 0x7D, 0xAF, 0x8A, 0xE7], 31, ("x", 20), 7 | 1 << 3, 6), ([0x62, 0xB2, 0x7D, 0x29, 0x8A, 0xC0], 16, ("x", 0), 1, 6), ([0x62, 0xB2, 0x7D, 0xAA, 0x8A, 0xE1], 17, ("x", 4), 2 | 1 << 3, 6), ([0x62, 0x22, 0x7D, 0x2A, 0x8A, 0xF9], 17, ("x", 31), 2, 6), ([0x62, 0x82, 0x7D, 0x2B, 0x8A, 0xC0], 24, ("x", 16), 3, 6), ([0x62, 0x12, 0x7D, 0xAD, 0x8A, 0xC9], 25, ("x", 9), 5 | 1 << 3, 6), ([0x62, 0xA2, 0x7D, 0x2E, 0x8A, 0xCC], 20, ("x", 17), 6, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vcompressps", ("x", a), b, 32, cc, size))
                base = [0x62, 0xB2, 0x7D, 0x2A, 0x8A, 0xE1]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xB3), (1, 0xB1), (1, 0xB0), (1, 0xB6), (1, 0xBA), (2, 0xFD), (2, 0x75), (2, 0x7C), (2, 0x7E), (2, 0x7F), (2, 0x65), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x22), (3, 0x28), (4, 0x88), (4, 0x8B), (4, 0x00), (4, 0xFF), (5, 0x61), (5, 0x21), (5, 0xA1)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in range(256):
                    m = machine(mod, k={2: mask}, ymm={17: packd(OLD) | (0xFF << 256), 4: packd(SRC)})
                    m.step(dec(mod, [0x62, 0xB2, 0x7D, 0x2A, 0x8A, 0xE1]))
                    self.assertEqual(m.zmm[17], model(SRC, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(SRC, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, ymm={17: packd(OLD) | (0xFF << 256), 4: packd(SRC)})
                    m.step(dec(mod, [0x62, 0xB2, 0x7D, 0xAA, 0x8A, 0xE1]))
                    self.assertEqual(m.zmm[17], model(SRC, OLD, mask, 1), hex(mask))
                # mask 0xAA: src odd lanes pack to dest 0..3, tail merges old
                m = machine(mod, k={2: 0xAA}, ymm={17: packd(OLD), 4: packd(SRC)})
                m.step(dec(mod, [0x62, 0xB2, 0x7D, 0x2A, 0x8A, 0xE1]))
                self.assertEqual(m.zmm[17], packd([SRC[1], SRC[3], SRC[5], SRC[7], OLD[4], OLD[5], OLD[6], OLD[7]]))
                # mask 0x0F zeroing: dest 0-3 = SRC[0..3], tail lanes 4-7 zero
                m = machine(mod, k={2: 0x0F}, ymm={17: packd(OLD), 4: packd(SRC)})
                m.step(dec(mod, [0x62, 0xB2, 0x7D, 0xAA, 0x8A, 0xE1]))
                self.assertEqual(m.zmm[17], packd(SRC[:4] + [0, 0, 0, 0]))
                # destination aliasing src: packed src read before write
                m = machine(mod, k={2: 0b10100101}, ymm={17: packd(SRC)})
                m.step(dec(mod, [0x62, 0xA2, 0x7D, 0x2A, 0x8A, 0xC9]))
                self.assertEqual(m.zmm[17], model(SRC, SRC, 0b10100101, 0))
                m = machine(mod, k={5: 0b10000001}, ymm={25: packd(OLD), 9: packd(SRC)})
                m.step(dec(mod, [0x62, 0x12, 0x7D, 0xAD, 0x8A, 0xC9]))
                self.assertEqual(m.zmm[25], model(SRC, OLD, 0b10000001, 1))
if __name__ == "__main__": unittest.main()
