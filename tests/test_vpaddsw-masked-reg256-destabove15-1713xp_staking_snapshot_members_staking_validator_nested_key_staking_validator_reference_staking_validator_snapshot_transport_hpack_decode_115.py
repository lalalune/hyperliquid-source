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

def packw(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out

S1 = [0, 1, 0x7FFF, 0x8000, 0x7FFF, 0x8000, 0xFFFE, 0x1234, 0xABCD, 0x00FF, 0xFF00, 7, 8, 0x7FFF, 0x0001, 0xFFFF]
S2 = [0, 0xFFFF, 1, 0xFFFF, 0x7FFF, 0x8000, 1, 0x4321, 0xDCBA, 0xFF00, 0x00FF, 8, 7, 0x8000, 0x0000, 0xFFFF]
OLD = [0x1111, 0x2222, 0x3333, 0x4444, 0x5555, 0x6666, 0x7777, 0x8888, 0x9999, 0xAAAA, 0xBBBB, 0xCCCC, 0xDDDD, 0xEEEE, 0xF0F0, 0x0F0F]
def s16(v): return v - 0x10000 if v & 0x8000 else v
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append(max(-32768, min(32767, s16(s1[lane]) + s16(s2[lane]))) & 0xFFFF)
        elif z: out.append(0)
        else: out.append(old[lane])
    return packw(out)

class MaskedReg256DestAbove15Vpaddsw(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE1, 0x55, 0x2A, 0xED, 0xCC], 17, ("x", 4), 82, 6), ([0x62, 0xE1, 0x55, 0xAA, 0xED, 0xCC], 17, ("x", 4), 90, 6), ([0x62, 0x21, 0x5D, 0xA7, 0xED, 0xFC], 31, ("x", 20), 335, 6), ([0x62, 0xE1, 0x7D, 0x29, 0xED, 0xC0], 16, ("x", 0), 1, 6), ([0x62, 0x81, 0x55, 0x2A, 0xED, 0xCF], 17, ("x", 31), 82, 6), ([0x62, 0x21, 0x7D, 0x23, 0xED, 0xC0], 24, ("x", 16), 259, 6), ([0x62, 0x41, 0x35, 0xAD, 0xED, 0xC9], 25, ("x", 9), 157, 6), ([0x62, 0xA1, 0x75, 0x26, 0xED, 0xE1], 20, ("x", 17), 278, 6), ([0x62, 0xA1, 0x75, 0x22, 0xED, 0xC9], 17, ("x", 17), 274, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpaddsw", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE1, 0x55, 0x2A, 0xED, 0xCC]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE0), (1, 0xE2), (1, 0xE3), (2, 0xD5), (2, 0x54), (2, 0x51), (2, 0x56), (3, 0x0A), (3, 0x6A), (3, 0x32), (3, 0x28), (4, 0xEC), (4, 0xE3), (4, 0x00), (4, 0xFF), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFF, 0xAAAA, 0x5555, 0x8001, 0x0FF0, 0x1FFFF, 0xFFFFFFFF]:
                    m = machine(mod, k={2: mask}, ymm={17: packw(OLD) | (0xFF << 256), 5: packw(S1), 4: packw(S2)})
                    m.step(dec(mod, [0x62, 0xE1, 0x55, 0x2A, 0xED, 0xCC]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, ymm={17: packw(OLD) | (0xFF << 256), 5: packw(S1), 4: packw(S2)})
                    m.step(dec(mod, [0x62, 0xE1, 0x55, 0xAA, 0xED, 0xCC]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xB0B0}, ymm={17: packw(S1)})
                m.step(dec(mod, [0x62, 0xA1, 0x75, 0x22, 0xED, 0xC9]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xB0B0, 0))
                m = machine(mod, k={5: 0xC0C0}, ymm={25: packw(OLD), 9: packw(S2)})
                m.step(dec(mod, [0x62, 0x41, 0x35, 0xAD, 0xED, 0xC9]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xC0C0, 1))
if __name__ == "__main__": unittest.main()
