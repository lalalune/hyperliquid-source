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

def machine(mod, ymm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (ymm or {}).items():
        m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    return m

def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out

SRC1 = [0, 1, 255, 128, 127, 64, 192, 2, 10, 246, 100, 156, 5, 5, 251, 251, 0, 255, 0, 255, 17, 34, 51, 68, 255, 254, 253, 252, 1, 2, 3, 4]
SRC2 = [0, 255, 1, 127, 128, 192, 64, 254, 246, 10, 156, 100, 5, 6, 250, 252, 255, 0, 255, 0, 68, 51, 34, 17, 1, 2, 3, 4, 255, 254, 253, 252]

def model(s1, s2):
    out = 0
    for q in range(4):
        total = sum(abs(s1[8 * q + i] - s2[8 * q + i]) for i in range(8))
        out |= total << (64 * q)
    return out

class Reg256DestAbove15Vpsadbw(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE1, 0x65, 0x28, 0xF6, 0xCC], 17, ("x", 4), 3, 6), ([0x62, 0x21, 0x65, 0x20, 0xF6, 0xFC], 31, ("x", 20), 19, 6), ([0x62, 0xE1, 0x7D, 0x28, 0xF6, 0xC0], 16, ("x", 0), 0, 6), ([0x62, 0x81, 0x1D, 0x20, 0xF6, 0xCF], 17, ("x", 31), 28, 6), ([0x62, 0x21, 0x05, 0x28, 0xF6, 0xC0], 24, ("x", 16), 15, 6), ([0x62, 0x41, 0x3D, 0x28, 0xF6, 0xC9], 25, ("x", 9), 8, 6), ([0x62, 0xA1, 0x05, 0x20, 0xF6, 0xE1], 20, ("x", 17), 31, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpsadbw", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE1, 0x65, 0x28, 0xF6, 0xCC]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE0), (1, 0xE3), (1, 0xE5), (2, 0xE5), (2, 0x61), (2, 0x64), (2, 0x66), (2, 0x67), (3, 0x08), (3, 0x48), (3, 0x68), (3, 0x38), (3, 0xA8), (3, 0x29), (3, 0x2F), (4, 0xF7), (4, 0x00), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                m = machine(mod, ymm={17: (0xFF << 256) | ((1 << 256) - 1), 3: pack(SRC1), 4: pack(SRC2)})
                m.step(dec(mod, [0x62, 0xE1, 0x65, 0x28, 0xF6, 0xCC]))
                self.assertEqual(m.zmm[17], model(SRC1, SRC2))
                self.assertEqual(m.xmm[17], model(SRC1, SRC2) & ((1 << 128) - 1))
                # extremes: group 2 all 0 vs 255 style sums, upper 48 bits of each qword zero
                for q in range(4):
                    self.assertEqual((m.zmm[17] >> (64 * q + 16)) & ((1 << 48) - 1), 0)
                self.assertEqual(m.zmm[17] >> 256, 0)
                m = machine(mod, ymm={16: 0, 0: pack([255] * 32)})
                m.step(dec(mod, [0x62, 0xE1, 0x7D, 0x28, 0xF6, 0xC0]))
                self.assertEqual(m.zmm[16], 0)
                # destination aliasing first source
                m = machine(mod, ymm={17: pack(SRC1), 4: pack(SRC2)})
                m.step(dec(mod, [0x62, 0xE1, 0x75, 0x20, 0xF6, 0xCC]))
                self.assertEqual(m.zmm[17], model(SRC1, SRC2))
                # destination aliasing second source
                m = machine(mod, ymm={17: pack(SRC2), 3: pack(SRC1)})
                m.step(dec(mod, [0x62, 0xA1, 0x65, 0x28, 0xF6, 0xC9]))
                self.assertEqual(m.zmm[17], model(SRC1, SRC2))
                m = machine(mod, ymm={25: 0, 8: pack(SRC2), 9: pack(SRC1)})
                m.step(dec(mod, [0x62, 0x41, 0x3D, 0x28, 0xF6, 0xC9]))
                self.assertEqual(m.zmm[25], model(SRC2, SRC1))
if __name__ == "__main__": unittest.main()
