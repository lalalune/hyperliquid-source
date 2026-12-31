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
def machine(mod, k=None, zmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (zmm or {}).items():
        m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    return m
BITS = 16; LANES = 32; LMASK = (1 << BITS) - 1
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & LMASK) << (BITS * i)
    return out
S1 = [0, 32767, 32768, 65535, 36396, 40495, 44594, 48693, 52792, 56891, 60990, 65089, 3652, 7751, 11850, 15949, 20048, 24147, 28246, 32345, 36444, 40543, 44642, 48741, 52840, 56939, 61038, 65137, 3700, 7799, 11898, 15997]
S2 = [32768, 65535, 0, 32767, 32769, 65534, 1, 16384, 9, 8200, 16391, 24582, 32773, 40964, 49155, 57346, 1, 8192, 16383, 24574, 32765, 40956, 49147, 57338, 65529, 8184, 16375, 24566, 32757, 40948, 49139, 57330]
OLD = [49152, 48895, 48638, 48381, 48124, 47867, 47610, 47353, 47096, 46839, 46582, 46325, 46068, 45811, 45554, 45297, 45040, 44783, 44526, 44269, 44012, 43755, 43498, 43241, 42984, 42727, 42470, 42213, 41956, 41699, 41442, 41185]
def model(src, old, mask, z):
    out = []
    for lane in range(LANES):
        if mask >> lane & 1:
            v = src[lane]; out.append(bin(v & 0xFFFF).count('1'))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [([98, 226, 253, 74, 84, 204], 17, ('x', 4), 2, 6), ([98, 226, 253, 202, 84, 204], 17, ('x', 4), 10, 6), ([98, 34, 253, 207, 84, 252], 31, ('x', 20), 15, 6), ([98, 226, 253, 73, 84, 192], 16, ('x', 0), 1, 6), ([98, 130, 253, 74, 84, 207], 17, ('x', 31), 2, 6), ([98, 34, 253, 75, 84, 192], 24, ('x', 16), 3, 6), ([98, 66, 253, 205, 84, 201], 25, ('x', 9), 13, 6), ([98, 162, 253, 78, 84, 225], 20, ('x', 17), 6, 6), ([98, 162, 253, 74, 84, 201], 17, ('x', 17), 2, 6), ([98, 2, 253, 76, 84, 244], 30, ('x', 28), 4, 6)]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpopcntw", ("x", a), b, 64, cc, size))
                base = [98, 226, 253, 74, 84, 204]
                bad = []
                for idx, val in [(1, 242), (1, 225), (1, 227), (1, 224), (1, 234), (1, 230), (2, 245), (2, 189), (2, 133), (2, 125), (2, 252), (2, 254), (2, 255), (2, 249), (3, 66), (3, 90), (3, 10), (3, 42), (3, 106), (3, 72), (4, 83), (4, 85), (4, 254), (5, 76), (5, 12), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 4294967295, 2863311530, 1431655765, 2147483649, 267390960, 8589934591, 1099511627775]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 4: pack(S2)})
                    m.step(dec(mod, [98, 226, 253, 74, 84, 204]))
                    self.assertEqual(m.zmm[17], model(S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 4: pack(S2)})
                    m.step(dec(mod, [98, 226, 253, 202, 84, 204]))
                    self.assertEqual(m.zmm[17], model(S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xb0b0b0b0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 162, 253, 74, 84, 201]))
                self.assertEqual(m.zmm[17], model(S1, S1, 0xb0b0b0b0, 0))
                m = machine(mod, k={5: 0xc0c0c0c0}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 66, 253, 205, 84, 201]))
                self.assertEqual(m.zmm[25], model(S2, OLD, 0xc0c0c0c0, 1))
                m = machine(mod, k={7: 0xf0f0f0f0}, zmm={31: pack(OLD), 20: pack(S1)})
                m.step(dec(mod, [98, 34, 253, 207, 84, 252]))
                self.assertEqual(m.zmm[31], model(S1, OLD, 0xf0f0f0f0, 1))
if __name__ == "__main__": unittest.main()
