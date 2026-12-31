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

def packq(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out

S1 = [0, 1, 0xFFFF, 0x8000, 0x1234, 0x7FFF, 0xABCD, 2, 0xFFFE, 0x0101, 0x8001, 0x5555, 0xAAAA, 0x00FF, 0xFF00, 0xFFFF]
S2 = [0, 0xFFFF, 2, 0x7FFF, 0x1111, 1, 0x5432, 0xFFFE, 3, 0xFEFE, 0x7FFF, 0xAAAA, 0x5555, 0xFF01, 0x00FF, 1]
OLD = [0x1111 * (i + 1) & 0xFFFF for i in range(16)]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append((s1[lane] + s2[lane]) & 0xFFFF)
        elif z: out.append(0)
        else: out.append(old[lane])
    return packq(out)

class MaskedReg256DestAbove15Vpaddw(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE1, 0x55, 0x2A, 0xFD, 0xCC], 17, ("x", 4), 82, 6), ([0x62, 0xE1, 0x55, 0xAA, 0xFD, 0xCC], 17, ("x", 4), 90, 6), ([0x62, 0x21, 0x5D, 0xA7, 0xFD, 0xFC], 31, ("x", 20), 335, 6), ([0x62, 0xE1, 0x7D, 0x29, 0xFD, 0xC0], 16, ("x", 0), 1, 6), ([0x62, 0x81, 0x55, 0x2A, 0xFD, 0xCF], 17, ("x", 31), 82, 6), ([0x62, 0x21, 0x7D, 0x23, 0xFD, 0xC0], 24, ("x", 16), 259, 6), ([0x62, 0x41, 0x35, 0xAD, 0xFD, 0xC9], 25, ("x", 9), 157, 6), ([0x62, 0xA1, 0x75, 0x26, 0xFD, 0xE1], 20, ("x", 17), 278, 6), ([0x62, 0xA1, 0x75, 0x22, 0xFD, 0xC9], 17, ("x", 17), 274, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpaddw", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE1, 0x55, 0x2A, 0xFD, 0xCC]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE0), (1, 0xE2), (1, 0xE3), (1, 0xE5), (1, 0xE9), (2, 0xD5), (2, 0x54), (2, 0x56), (2, 0x51), (3, 0x28), (3, 0x0A), (3, 0x6A), (3, 0x3A), (4, 0xFC), (4, 0xFE), (4, 0x00), (4, 0xFF), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFF, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x1FFFF, 0xFFFFFFFF]:
                    m = machine(mod, k={2: mask}, ymm={17: packq(OLD) | (0xFF << 256), 5: packq(S1), 4: packq(S2)})
                    m.step(dec(mod, [0x62, 0xE1, 0x55, 0x2A, 0xFD, 0xCC]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, ymm={17: packq(OLD) | (0xFF << 256), 5: packq(S1), 4: packq(S2)})
                    m.step(dec(mod, [0x62, 0xE1, 0x55, 0xAA, 0xFD, 0xCC]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xAAAA}, ymm={17: packq(S1)})
                m.step(dec(mod, [0x62, 0xA1, 0x75, 0x22, 0xFD, 0xC9]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xAAAA, 0))
                m = machine(mod, k={5: 0xFF00}, ymm={25: packq(OLD), 9: packq(S2)})
                m.step(dec(mod, [0x62, 0x41, 0x35, 0xAD, 0xFD, 0xC9]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xFF00, 1))
if __name__ == "__main__": unittest.main()
