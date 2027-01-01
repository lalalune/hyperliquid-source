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
BITS = 64; LANES = 8; LMASK = (1 << 64) - 1
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & LMASK) << (BITS * i)
    return out
S1 = [1229782938533634594, 1302123111371711267, 1374463284209787940, 1446803457047864613, 1519143629885941286, 1591483802724017959, 1663823975562094632, 1736164148400171305]
S2 = [16045690981097406464, 16045690981097406465, 16045690981097406466, 16045690981097406467, 16045690981097406468, 16045690981097406469, 16045690981097406470, 16045690981097406471]
OLD = [11574427651397386240, 11574427651683717393, 11574427651970048546, 11574427652256379699, 11574427652542710852, 11574427652829042005, 11574427653115373158, 11574427653401704311]
def model(src, old, mask, z):
    out = []
    for i in range(8):
        if mask >> i & 1: out.append(src[0])
        elif z: out.append(0)
        else: out.append(old[i])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 226, 125, 74, 89, 205], 17, ('x', 5), 2, 6), ([98, 226, 125, 202, 89, 205], 17, ('x', 5), 10, 6), ([98, 34, 125, 207, 89, 252], 31, ('x', 20), 15, 6), ([98, 226, 125, 73, 89, 192], 16, ('x', 0), 1, 6), ([98, 130, 125, 74, 89, 207], 17, ('x', 31), 2, 6), ([98, 34, 125, 75, 89, 192], 24, ('x', 16), 3, 6), ([98, 66, 125, 205, 89, 201], 25, ('x', 9), 13, 6), ([98, 162, 125, 78, 89, 225], 20, ('x', 17), 6, 6), ([98, 162, 125, 74, 89, 201], 17, ('x', 17), 2, 6), ([98, 2, 125, 76, 89, 244], 30, ('x', 28), 4, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vbroadcasti32x2", ("x", a), b, 64, cc, size))
                base = [98, 226, 125, 74, 89, 205]
                bad = []
                for idx, val in [(1, 224), (1, 225), (1, 227), (1, 242), (2, 253), (2, 121), (2, 124), (2, 126), (2, 127), (2, 117), (2, 61), (2, 5), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (3, 66), (4, 90), (4, 88), (4, 0), (4, 255), (5, 13), (5, 77), (5, 141)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 170, 85, 129, 60, 511, 65535, 5, 240]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S2)})
                    m.step(dec(mod, [98, 226, 125, 74, 89, 205]))
                    self.assertEqual(m.zmm[17], model(S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S2)})
                    m.step(dec(mod, [98, 226, 125, 202, 89, 205]))
                    self.assertEqual(m.zmm[17], model(S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xb0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 162, 125, 74, 89, 201]))
                self.assertEqual(m.zmm[17], model(S1, S1, 0xb0, 0))
                m = machine(mod, k={5: 0xc0}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 66, 125, 205, 89, 201]))
                self.assertEqual(m.zmm[25], model(S2, OLD, 0xc0, 1))
                m = machine(mod, k={7: 0xf0}, zmm={31: pack(OLD), 20: pack(S1)})
                m.step(dec(mod, [98, 34, 125, 207, 89, 252]))
                self.assertEqual(m.zmm[31], model(S1, OLD, 0xf0, 1))
    def test_anchors(self):
        # only low 64 bits broadcast; mask bit7 alone, zeroing
        for mod in MODULES:
            m = machine(mod, k={2: 0x80}, zmm={17: pack(OLD), 5: pack(S2)})
            m.step(dec(mod, [98, 226, 125, 202, 89, 205]))
            self.assertEqual(m.zmm[17], S2[0] << (64 * 7))
            m = machine(mod, k={2: 0xFF}, zmm={17: pack(OLD), 5: pack(S2)})
            m.step(dec(mod, [98, 226, 125, 74, 89, 205]))
            self.assertEqual(m.zmm[17], pack([S2[0]] * 8))
            self.assertNotEqual(S2[0], S2[1])
if __name__ == "__main__": unittest.main()
