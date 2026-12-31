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

def machine(mod, k=None, zmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (zmm or {}).items():
        m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    return m

def packq(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out

S1 = [0, 0x3FF0000000000000, 0xAAAAAAAAAAAAAAAA, 0x0123456789ABCDEF, 0x8000000000000000, 0x00000000FFFFFFFF, 0xFF00FF00FF00FF00, 0x7FF8000000000001]
S2 = [0xFFFFFFFFFFFFFFFF, 0x4000000000000000, 0x5555555555555555, 0xFEDCBA9876543210, 0x0000000000000001, 0xFFFFFFFF00000000, 0x00FF00FF00FF00FF, 0x0008000000000000]
OLD = [0x1111111111111111, 0x2222222222222222, 0x3333333333333333, 0x4444444444444444, 0x5555555555555555, 0x6666666666666666, 0x7777777777777777, 0x8888888888888888]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append(s1[lane] | s2[lane])
        elif z: out.append(0)
        else: out.append(old[lane])
    return packq(out)

class MaskedReg512DestAbove15Vorpd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE1, 0xD5, 0x4A, 0x56, 0xCC], 17, ("x", 4), 82, 6), ([0x62, 0xE1, 0xD5, 0xCA, 0x56, 0xCC], 17, ("x", 4), 90, 6), ([0x62, 0x01, 0xDD, 0x47, 0x56, 0xFF], 31, ("x", 31), 327, 6), ([0x62, 0xE1, 0xFD, 0x49, 0x56, 0xC0], 16, ("x", 0), 1, 6), ([0x62, 0x81, 0xD5, 0x4A, 0x56, 0xCF], 17, ("x", 31), 82, 6), ([0x62, 0x21, 0xFD, 0x43, 0x56, 0xC0], 24, ("x", 16), 259, 6), ([0x62, 0x41, 0xB5, 0xCD, 0x56, 0xC9], 25, ("x", 9), 157, 6), ([0x62, 0xA1, 0xF5, 0x46, 0x56, 0xE1], 20, ("x", 17), 278, 6), ([0x62, 0xA1, 0xF5, 0x42, 0x56, 0xC9], 17, ("x", 17), 274, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vorpd", ("x", a), b, 64, cc, size))
                base = [0x62, 0xE1, 0xD5, 0x4A, 0x56, 0xCC]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE0), (1, 0xE2), (1, 0xE3), (1, 0xE9), (1, 0xE5), (2, 0x55), (2, 0xD4), (2, 0xD6), (2, 0xD7), (2, 0xD1), (3, 0x0A), (3, 0x2A), (3, 0x6A), (3, 0x5A), (3, 0x48), (4, 0x54), (4, 0x55), (4, 0x57), (4, 0x00), (4, 0xFF), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0x3C, 0x1FF, 0xFFFFFFFF]:
                    m = machine(mod, k={2: mask}, zmm={17: packq(OLD), 5: packq(S1), 4: packq(S2)})
                    m.step(dec(mod, [0x62, 0xE1, 0xD5, 0x4A, 0x56, 0xCC]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: packq(OLD), 5: packq(S1), 4: packq(S2)})
                    m.step(dec(mod, [0x62, 0xE1, 0xD5, 0xCA, 0x56, 0xCC]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xB0}, zmm={17: packq(S1)})
                m.step(dec(mod, [0x62, 0xA1, 0xF5, 0x42, 0x56, 0xC9]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xB0, 0))
                m = machine(mod, k={5: 0xC0}, zmm={25: packq(OLD), 9: packq(S2)})
                m.step(dec(mod, [0x62, 0x41, 0xB5, 0xCD, 0x56, 0xC9]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xC0, 1))
                m = machine(mod, k={7: 0x5A}, zmm={31: packq(OLD), 20: packq(S1)})
                m.step(dec(mod, [0x62, 0x01, 0xDD, 0x47, 0x56, 0xFF]))
                self.assertEqual(m.zmm[31], model(S1, OLD, OLD, 0x5A, 0))
if __name__ == "__main__": unittest.main()
