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
def packb(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out
def packw(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
S1 = [-300, -263, -226, -189, -152, -115, -78, -41, -4, 33, 70, 107, 144, 181, 218, 255, 292, 329, 366, 403, 440, 477, 514, 551, 588, 625, 662, 699, 736, 773, 810, 847]
S2 = [-32768, -1, 0, 1, 127, 255, 256, 32767, -100, -81, -62, -43, -24, -5, 14, 33, 52, 71, 90, 109, 128, 147, 166, 185, 204, 223, 242, 261, 280, 299, 318, 337]
OLD = [160, 161, 162, 163, 164, 165, 166, 167, 168, 169, 170, 171, 172, 173, 174, 175, 176, 177, 178, 179, 180, 181, 182, 183, 184, 185, 186, 187, 188, 189, 190, 191]
def sat(v):
    return -128 if v < -128 else 127 if v > 127 else v
def model(src, old, mask, z):
    out = []
    for i in range(32):
        if mask >> i & 1: out.append(sat(src[i]) & 0xFF)
        elif z: out.append(0)
        else: out.append(old[i])
    return packb(out)
class MaskedReg512SrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 226, 126, 74, 32, 201], 1, ('x', 17), 2, 6), ([98, 226, 126, 202, 32, 201], 1, ('x', 17), 10, 6), ([98, 66, 126, 207, 32, 255], 15, ('x', 31), 15, 6), ([98, 226, 126, 73, 32, 192], 0, ('x', 16), 1, 6), ([98, 66, 126, 75, 32, 193], 9, ('x', 24), 3, 6), ([98, 66, 126, 205, 32, 200], 8, ('x', 25), 13, 6), ([98, 226, 126, 78, 32, 231], 7, ('x', 20), 6, 6), ([98, 98, 126, 204, 32, 227], 3, ('x', 28), 12, 6), ([98, 66, 126, 74, 32, 244], 12, ('x', 30), 2, 6), ([98, 226, 126, 207, 32, 221], 5, ('x', 19), 15, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmovswb", ("x", a), b, 32, cc, size))
                base = [98, 226, 126, 74, 32, 201]
                bad = []
                for idx, val in [(1, 224), (1, 225), (1, 227), (1, 162), (1, 242), (1, 234), (1, 230), (2, 254), (2, 122), (2, 124), (2, 125), (2, 127), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (3, 66), (4, 16), (4, 33), (4, 0), (4, 255), (5, 9), (5, 73), (5, 137)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 4294967295, 2863311530, 1431655765, 2147483649, 1010580540, 8589934591, 1099511627775, 5, 4278255360, 18446744069414584320]:
                    m = machine(mod, k={2: mask}, zmm={1: packb(OLD) | (0xFF << 256), 17: packw(S2)})
                    m.step(dec(mod, [98, 226, 126, 74, 32, 201]))
                    self.assertEqual(m.zmm[1], model(S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[1], model(S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={1: packb(OLD) | (0xFF << 256), 17: packw(S2)})
                    m.step(dec(mod, [98, 226, 126, 202, 32, 201]))
                    self.assertEqual(m.zmm[1], model(S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={3: 0xb0b0b0b0}, zmm={9: packb(OLD), 24: packw(S1)})
                m.step(dec(mod, [98, 66, 126, 75, 32, 193]))
                self.assertEqual(m.zmm[9], model(S1, OLD, 0xb0b0b0b0, 0))
                m = machine(mod, k={5: 0xc0c0c0c0}, zmm={8: packb(OLD), 25: packw(S2)})
                m.step(dec(mod, [98, 66, 126, 205, 32, 200]))
                self.assertEqual(m.zmm[8], model(S2, OLD, 0xc0c0c0c0, 1))
                m = machine(mod, k={7: 0xf0f0f0f0}, zmm={15: packb(OLD), 31: packw(S1)})
                m.step(dec(mod, [98, 66, 126, 207, 32, 255]))
                self.assertEqual(m.zmm[15], model(S1, OLD, 0xf0f0f0f0, 1))
    def test_anchors(self):
        for mod in MODULES:
            # saturation anchors: below -128 -> -128, above 127 -> 127
            src = [-32768, -129, -128, -1, 0, 127, 128, 32767] + [0] * 24
            m = machine(mod, k={2: 0xFFFFFFFF}, zmm={1: packb(OLD), 17: packw(src)})
            m.step(dec(mod, [98, 226, 126, 74, 32, 201]))
            self.assertEqual([m.zmm[1] >> (8*i) & 0xFF for i in range(8)], [0x80, 0x80, 0x80, 0xFF, 0, 127, 127, 127])
            # lone mask bit 31 takes word 31, rest zeroed with {z}
            m = machine(mod, k={2: 1 << 31}, zmm={1: packb(OLD), 17: packw(S2)})
            m.step(dec(mod, [98, 226, 126, 202, 32, 201]))
            self.assertEqual(m.zmm[1], (sat(S2[31]) & 0xFF) << (8*31))
            # mask bits above 31 ignored
            m = machine(mod, k={2: 0xFFFFFFFF00000000}, zmm={1: packb(OLD), 17: packw(S2)})
            m.step(dec(mod, [98, 226, 126, 74, 32, 201]))
            self.assertEqual(m.zmm[1], packb(OLD))
if __name__ == "__main__": unittest.main()
