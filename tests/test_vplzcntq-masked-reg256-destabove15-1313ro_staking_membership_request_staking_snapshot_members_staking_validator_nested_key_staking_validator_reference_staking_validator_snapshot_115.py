
import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
MODULES = [staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115]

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

SRC = [0, 1, 0x8000000000000000, 0x00F0F0F0F0F0F0F0]
SRC2 = [0xFFFFFFFFFFFFFFFF, 0x7FFFFFFFFFFFFFFF, 2, 0x00000000FFFFFFFF]
OLD = [0xA0A0A0A0A0A0A0A0, 0x1111111111111111, 0x2222222222222222, 0x3333333333333333]
def model(src, old, mask, z):
    out = []
    for lane in range(4):
        if mask >> lane & 1:
            v = src[lane]
            out.append(64 if v == 0 else 64 - v.bit_length())
        elif z: out.append(0)
        else: out.append(old[lane])
    return packq(out)

class MaskedReg256DestAbove15Vplzcntq(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE2, 0xFD, 0x2A, 0x44, 0xCC], 17, ("x", 4), 2, 6), ([0x62, 0xE2, 0xFD, 0xAA, 0x44, 0xCC], 17, ("x", 4), 10, 6), ([0x62, 0x22, 0xFD, 0xAF, 0x44, 0xFC], 31, ("x", 20), 15, 6), ([0x62, 0xE2, 0xFD, 0x29, 0x44, 0xC0], 16, ("x", 0), 1, 6), ([0x62, 0x82, 0xFD, 0x2A, 0x44, 0xCF], 17, ("x", 31), 2, 6), ([0x62, 0x22, 0xFD, 0x2B, 0x44, 0xC0], 24, ("x", 16), 3, 6), ([0x62, 0x42, 0xFD, 0xAD, 0x44, 0xC9], 25, ("x", 9), 13, 6), ([0x62, 0xA2, 0xFD, 0x2E, 0x44, 0xE1], 20, ("x", 17), 6, 6), ([0x62, 0xA2, 0xFD, 0x2A, 0x44, 0xC9], 17, ("x", 17), 2, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vplzcntq", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE2, 0xFD, 0x2A, 0x44, 0xCC]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (1, 0xE0), (1, 0xE6), (1, 0xEA), (2, 0xFC), (2, 0xFE), (2, 0xFF), (2, 0x7D), (2, 0xF5), (2, 0xED), (3, 0x28), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x22), (4, 0x45), (4, 0x43), (5, 0x8C), (5, 0x0C), (5, 0x4C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xF, 0xA, 0x5, 0x9, 0x6, 0x1F, 0xFFFFFFFF]:
                    m = machine(mod, k={2: mask}, ymm={17: packq(OLD) | (0xFF << 256), 4: packq(SRC)})
                    m.step(dec(mod, [0x62, 0xE2, 0xFD, 0x2A, 0x44, 0xCC]))
                    self.assertEqual(m.zmm[17], model(SRC, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(SRC, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, ymm={17: packq(OLD) | (0xFF << 256), 4: packq(SRC)})
                    m.step(dec(mod, [0x62, 0xE2, 0xFD, 0xAA, 0x44, 0xCC]))
                    self.assertEqual(m.zmm[17], model(SRC, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xF}, ymm={17: packq(SRC2)})
                m.step(dec(mod, [0x62, 0xA2, 0xFD, 0x2A, 0x44, 0xC9]))
                self.assertEqual(m.zmm[17], model(SRC2, SRC2, 0xF, 0))
                m = machine(mod, k={5: 0xA}, ymm={25: packq(OLD), 9: packq(SRC2)})
                m.step(dec(mod, [0x62, 0x42, 0xFD, 0xAD, 0x44, 0xC9]))
                self.assertEqual(m.zmm[25], model(SRC2, OLD, 0xA, 1))
if __name__ == "__main__": unittest.main()
