import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_listed_set115  # noqa: E402
import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
MODULES = [staking_listed_set115, staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115]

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

def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out

SRC = [0x0000, 0xFFFF, 0x8001, 0x00FF, 0xFF00, 0xAAAA, 0x5555, 0x1234,
       0x0001, 0x8000, 0x7FFF, 0xF0F0, 0x0F0F, 0x3333, 0xCCCC, 0xBEEF]
SRC2 = [0xDEAD, 0xCAFE, 0x0101, 0x1010, 0xFEFE, 0xEFEF, 0x0003, 0xC000,
        0x3C3C, 0x5A5A, 0xA5A5, 0x9999, 0x6666, 0x1111, 0x2222, 0x4444]
OLD = [0xA000 + 0x0101 * i for i in range(16)]

def model(src, old, mask, z):
    return pack([bin(src[i]).count("1") if mask >> i & 1
                 else (0 if z else old[i]) for i in range(16)])

class MaskedReg256DestAbove15Vpopcntw(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE2, 0xFD, 0x29, 0x54, 0xC2], 16, ("x", 2), 1, 6), ([0x62, 0x02, 0xFD, 0xAF, 0x54, 0xFE], 31, ("x", 30), 7 | 1 << 3, 6), ([0x62, 0xA2, 0xFD, 0x29, 0x54, 0xC0], 16, ("x", 16), 1, 6), ([0x62, 0xE2, 0xFD, 0x2A, 0x54, 0xCC], 17, ("x", 4), 2, 6), ([0x62, 0xE2, 0xFD, 0xAA, 0x54, 0xCC], 17, ("x", 4), 2 | 1 << 3, 6), ([0x62, 0x82, 0xFD, 0x2A, 0x54, 0xCF], 17, ("x", 31), 2, 6), ([0x62, 0x22, 0xFD, 0x2B, 0x54, 0xC0], 24, ("x", 16), 3, 6), ([0x62, 0x42, 0xFD, 0xAD, 0x54, 0xC9], 25, ("x", 9), 5 | 1 << 3, 6), ([0x62, 0xA2, 0xFD, 0x2E, 0x54, 0xE1], 20, ("x", 17), 6, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpopcntw", ("x", a), b, 16, cc, size))
                base = [0x62, 0xE2, 0xFD, 0x2A, 0x54, 0xCC]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (1, 0xE0), (1, 0xE6), (1, 0xEA), (2, 0x7D), (2, 0xFC), (2, 0xFE), (2, 0xFF), (2, 0xED), (2, 0xF9), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x22), (3, 0x28), (4, 0xFF), (4, 0x00), (4, 0x53), (4, 0x55), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for src in (SRC, SRC2):
                    for mask in [0, 0xFFFF, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x3C3C]:
                        m = machine(mod, k={2: mask}, ymm={17: pack(OLD) | (0xFF << 256), 4: pack(src)})
                        m.step(dec(mod, [0x62, 0xE2, 0xFD, 0x2A, 0x54, 0xCC]))
                        self.assertEqual(m.zmm[17], model(src, OLD, mask, 0), hex(mask))
                        self.assertEqual(m.xmm[17], model(src, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                        m = machine(mod, k={2: mask}, ymm={17: pack(OLD) | (0xFF << 256), 4: pack(src)})
                        m.step(dec(mod, [0x62, 0xE2, 0xFD, 0xAA, 0x54, 0xCC]))
                        self.assertEqual(m.zmm[17], model(src, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xFFFF}, ymm={17: pack(OLD), 4: pack(SRC)})
                m.step(dec(mod, [0x62, 0xE2, 0xFD, 0x2A, 0x54, 0xCC]))
                lanes = [(m.zmm[17] >> (16 * i)) & 0xFFFF for i in range(16)]
                self.assertEqual(lanes[:8], [0, 16, 2, 8, 8, 8, 8, 5])
                # destination aliasing src: src read before write
                m = machine(mod, k={2: 0xAAAA}, ymm={17: pack(SRC)})
                m.step(dec(mod, [0x62, 0xA2, 0xFD, 0x2A, 0x54, 0xC9]))
                self.assertEqual(m.zmm[17], model(SRC, SRC, 0xAAAA, 0))
                m = machine(mod, k={5: 0x8001}, ymm={25: pack(OLD), 9: pack(SRC2)})
                m.step(dec(mod, [0x62, 0x42, 0xFD, 0xAD, 0x54, 0xC9]))
                self.assertEqual(m.zmm[25], model(SRC2, OLD, 0x8001, 1))
if __name__ == "__main__": unittest.main()
