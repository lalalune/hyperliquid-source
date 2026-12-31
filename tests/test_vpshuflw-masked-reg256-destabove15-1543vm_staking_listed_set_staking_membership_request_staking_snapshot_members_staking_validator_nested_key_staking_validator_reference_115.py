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

def packw(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out

SRC = [0x1000 + i for i in range(16)]
OLD = [0xA000 + i for i in range(16)]
def model(src, old, mask, z, imm8):
    sh = [0] * 16
    for chunk in range(2):
        base = chunk * 8
        for i in range(4):
            sh[base + i] = src[base + ((imm8 >> (2 * i)) & 3)]
        for i in range(4, 8):
            sh[base + i] = src[base + i]
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append(sh[lane])
        elif z: out.append(0)
        else: out.append(old[lane])
    return packw(out)

class MaskedReg256DestAbove15Vpshuflw(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE1, 0x7F, 0x2A, 0x70, 0xCD, 0x1B], 17, ("x", 5), 434, 7), ([0x62, 0xE1, 0x7F, 0xAA, 0x70, 0xCD, 0x1B], 17, ("x", 5), 442, 7), ([0x62, 0x21, 0x7F, 0xAF, 0x70, 0xFC, 0xE4], 31, ("x", 20), 3663, 7), ([0x62, 0xE1, 0x7F, 0x29, 0x70, 0xC0, 0x00], 16, ("x", 0), 1, 7), ([0x62, 0x81, 0x7F, 0x2A, 0x70, 0xCF, 0x55], 17, ("x", 31), 1362, 7), ([0x62, 0x21, 0x7F, 0x2B, 0x70, 0xC0, 0xAA], 24, ("x", 16), 2723, 7), ([0x62, 0x41, 0x7F, 0xAD, 0x70, 0xC9, 0xFF], 25, ("x", 9), 4093, 7), ([0x62, 0xA1, 0x7F, 0x2E, 0x70, 0xE1, 0x39], 20, ("x", 17), 918, 7), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpshuflw", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE1, 0x7F, 0x2A, 0x70, 0xCD, 0x1B]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE0), (1, 0xE3), (1, 0xE5), (1, 0xE9), (2, 0xFF), (2, 0x7E), (2, 0x7D), (2, 0x7C), (2, 0x7B), (2, 0x77), (3, 0x28), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x22), (4, 0x6F), (4, 0x71), (4, 0x00), (4, 0xFF), (5, 0x8D), (5, 0x4D), (5, 0x0D)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF2] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFF, 0xAAAA, 0x5555, 0x9999, 0x6666, 0x00FF, 0xFF00, 0x1FFFF, 0xFFFFFFFF]:
                    m = machine(mod, k={2: mask}, ymm={17: packw(OLD) | (0xFF << 256), 5: packw(SRC)})
                    m.step(dec(mod, [0x62, 0xE1, 0x7F, 0x2A, 0x70, 0xCD, 0x1B]))
                    self.assertEqual(m.zmm[17], model(SRC, OLD, mask, 0, 0x1B), hex(mask))
                    self.assertEqual(m.xmm[17], model(SRC, OLD, mask, 0, 0x1B) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, ymm={17: packw(OLD) | (0xFF << 256), 5: packw(SRC)})
                    m.step(dec(mod, [0x62, 0xE1, 0x7F, 0xAA, 0x70, 0xCD, 0x1B]))
                    self.assertEqual(m.zmm[17], model(SRC, OLD, mask, 1, 0x1B), hex(mask))
                for imm8, raw in [(0x00, [0x62, 0xE1, 0x7F, 0x29, 0x70, 0xC0, 0x00]), (0xE4, [0x62, 0x21, 0x7F, 0xAF, 0x70, 0xFC, 0xE4]), (0xFF, [0x62, 0x41, 0x7F, 0xAD, 0x70, 0xC9, 0xFF])]:
                    m = machine(mod, k={1: 0xFFFF, 7: 0xFFFF, 5: 0xFFFF}, ymm={16: packw(OLD), 0: packw(SRC), 31: packw(OLD), 20: packw(SRC), 25: packw(OLD), 9: packw(SRC)})
                    m.step(dec(mod, raw))
                    dest = {0x00: 16, 0xE4: 31, 0xFF: 25}[imm8]
                    self.assertEqual(m.zmm[dest], model(SRC, OLD, 0xFFFF, 1 if imm8 else 0, imm8), hex(imm8))
                m = machine(mod, k={6: 0xAAAA}, ymm={20: packw(OLD), 17: packw(SRC)})
                m.step(dec(mod, [0x62, 0xA1, 0x7F, 0x2E, 0x70, 0xE1, 0x39]))
                self.assertEqual(m.zmm[20], model(SRC, OLD, 0xAAAA, 0, 0x39))
                m = machine(mod, k={2: 0x5555}, ymm={17: packw(SRC)})
                m.step(dec(mod, [0x62, 0xA1, 0x7F, 0x2A, 0x70, 0xC9, 0x1B]))
                self.assertEqual(m.zmm[17], model(SRC, SRC, 0x5555, 0, 0x1B))
if __name__ == "__main__": unittest.main()
