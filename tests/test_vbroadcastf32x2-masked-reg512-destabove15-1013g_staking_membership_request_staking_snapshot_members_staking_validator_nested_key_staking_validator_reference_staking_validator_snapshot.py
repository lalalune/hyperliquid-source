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
BITS = 32; LANES = 16; LMASK = 0xFFFFFFFF
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & LMASK) << (BITS * i)
    return out
S1 = [286326784, 303169793, 320012802, 336855811, 353698820, 370541829, 387384838, 404227847, 421070856, 437913865, 454756874, 471599883, 488442892, 505285901, 522128910, 538971919]
S2 = [572653568, 589496577, 606339586, 623182595, 640025604, 656868613, 673711622, 690554631, 707397640, 724240649, 741083658, 757926667, 774769676, 791612685, 808455694, 825298703]
OLD = [858980352, 875823361, 892666370, 909509379, 926352388, 943195397, 960038406, 976881415, 993724424, 1010567433, 1027410442, 1044253451, 1061096460, 1077939469, 1094782478, 1111625487]
def model(src, old, mask, z):
    out = []
    for i in range(16):
        if mask >> i & 1: out.append(src[i & 1])
        elif z: out.append(0)
        else: out.append(old[i])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 226, 125, 74, 25, 204], 17, ('x', 4), 2, 6), ([98, 226, 125, 202, 25, 204], 17, ('x', 4), 10, 6), ([98, 34, 125, 207, 25, 252], 31, ('x', 20), 15, 6), ([98, 226, 125, 73, 25, 192], 16, ('x', 0), 1, 6), ([98, 130, 125, 74, 25, 207], 17, ('x', 31), 2, 6), ([98, 34, 125, 75, 25, 192], 24, ('x', 16), 3, 6), ([98, 66, 125, 205, 25, 201], 25, ('x', 9), 13, 6), ([98, 162, 125, 78, 25, 225], 20, ('x', 17), 6, 6), ([98, 162, 125, 74, 25, 201], 17, ('x', 17), 2, 6), ([98, 2, 125, 76, 25, 244], 30, ('x', 28), 4, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vbroadcastf32x2", ("x", a), b, 64, cc, size))
                base = [98, 226, 125, 74, 25, 204]
                bad = []
                for idx, val in [(1, 224), (1, 225), (1, 227), (1, 242), (2, 253), (2, 121), (2, 124), (2, 126), (2, 127), (2, 117), (2, 61), (2, 5), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (3, 66), (4, 24), (4, 26), (4, 89), (4, 255), (5, 12), (5, 76), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 43690, 21845, 32769, 15420, 131071, 16777215, 5, 65280]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 4: pack(S2)})
                    m.step(dec(mod, [98, 226, 125, 74, 25, 204]))
                    self.assertEqual(m.zmm[17], model(S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 4: pack(S2)})
                    m.step(dec(mod, [98, 226, 125, 202, 25, 204]))
                    self.assertEqual(m.zmm[17], model(S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xb0b0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 162, 125, 74, 25, 201]))
                self.assertEqual(m.zmm[17], model(S1, S1, 0xb0b0, 0))
                m = machine(mod, k={5: 0xc0c0}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 66, 125, 205, 25, 201]))
                self.assertEqual(m.zmm[25], model(S2, OLD, 0xc0c0, 1))
                m = machine(mod, k={7: 0xf0f0}, zmm={31: pack(OLD), 20: pack(S1)})
                m.step(dec(mod, [98, 34, 125, 207, 25, 252]))
                self.assertEqual(m.zmm[31], model(S1, OLD, 0xf0f0, 1))
    def test_anchors(self):
        # mask per dword: bits 0,2 take source dword 0; bit 1 clear merges
        for mod in MODULES:
            m = machine(mod, k={2: 0b101}, zmm={17: pack(OLD), 4: pack(S2)})
            m.step(dec(mod, [98, 226, 125, 74, 25, 204]))
            self.assertEqual([m.zmm[17] >> (32*i) & 0xFFFFFFFF for i in range(4)], [S2[0], OLD[1], S2[0], OLD[3]])
            # lone bit 15 (odd) takes source dword 1, zeroing elsewhere
            m = machine(mod, k={2: 1 << 15}, zmm={17: pack(OLD), 4: pack(S2)})
            m.step(dec(mod, [98, 226, 125, 202, 25, 204]))
            self.assertEqual(m.zmm[17], S2[1] << (32*15))
            # mask bits above 15 ignored even when set
            m = machine(mod, k={2: 0xFFFF0000}, zmm={17: pack(OLD), 4: pack(S2)})
            m.step(dec(mod, [98, 226, 125, 202, 25, 204]))
            self.assertEqual(m.zmm[17], 0)
if __name__ == "__main__": unittest.main()
