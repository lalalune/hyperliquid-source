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
def packd(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
S1 = [127, -128, 128, -129, 100000, -100000, 0, -1, 1, 255, -255, 32767, -32768, 42, -42, 200]
S2 = [2147483647, -2147483648, 126, -127, 129, -130, 1000, -1000, 63, -64, 127, -128, 128, -129, 0, -1]
OLD = [160, 161, 162, 163, 164, 165, 166, 167, 168, 169, 170, 171, 172, 173, 174, 175]
def model(src, old, mask, z):
    out = []
    for i in range(16):
        if mask >> i & 1: out.append(max(-128, min(127, src[i])) & 0xFF)
        elif z: out.append(0)
        else: out.append(old[i])
    return packb(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 126, 74, 33, 225], 17, ('x', 4), 2, 6), ([98, 178, 126, 202, 33, 225], 17, ('x', 4), 10, 6), ([98, 130, 126, 207, 33, 231], 31, ('x', 20), 15, 6), ([98, 178, 126, 73, 33, 192], 16, ('x', 0), 1, 6), ([98, 34, 126, 74, 33, 249], 17, ('x', 31), 2, 6), ([98, 130, 126, 75, 33, 192], 24, ('x', 16), 3, 6), ([98, 18, 126, 205, 33, 201], 25, ('x', 9), 13, 6), ([98, 162, 126, 78, 33, 204], 20, ('x', 17), 6, 6), ([98, 162, 126, 74, 33, 201], 17, ('x', 17), 2, 6), ([98, 2, 126, 76, 33, 230], 30, ('x', 28), 4, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmovsdb", ("x", a), b, 16, cc, size))
                base = [98, 178, 126, 74, 33, 225]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 242), (1, 186), (1, 182), (2, 254), (2, 122), (2, 124), (2, 125), (2, 127), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (3, 66), (4, 49), (4, 17), (4, 32), (4, 0), (4, 255), (5, 33), (5, 97), (5, 161)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 43690, 21845, 32769, 15420, 131071, 1048575, 5, 65280, 4294901760]:
                    m = machine(mod, k={2: mask}, zmm={17: packb(OLD) | (0xFF << 128), 4: packd(S2)})
                    m.step(dec(mod, [98, 178, 126, 74, 33, 225]))
                    self.assertEqual(m.zmm[17], model(S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S2, OLD, mask, 0), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: packb(OLD) | (0xFF << 128), 4: packd(S2)})
                    m.step(dec(mod, [98, 178, 126, 202, 33, 225]))
                    self.assertEqual(m.zmm[17], model(S2, OLD, mask, 1), hex(mask))
                alias_old = [(packd(S1) >> (8 * i)) & 0xFF for i in range(16)]
                m = machine(mod, k={2: 0xb0b0}, zmm={17: packd(S1)})
                m.step(dec(mod, [98, 162, 126, 74, 33, 201]))
                self.assertEqual(m.zmm[17], model(S1, alias_old, 0xb0b0, 0))
                m = machine(mod, k={5: 0xc0c0}, zmm={25: packb(OLD), 9: packd(S2)})
                m.step(dec(mod, [98, 18, 126, 205, 33, 201]))
                self.assertEqual(m.zmm[25], model(S2, OLD, 0xc0c0, 1))
                m = machine(mod, k={7: 0xf0f0}, zmm={31: packb(OLD), 20: packd(S1)})
                m.step(dec(mod, [98, 130, 126, 207, 33, 231]))
                self.assertEqual(m.zmm[31], model(S1, OLD, 0xf0f0, 1))
    def test_anchors(self):
        for mod in MODULES:
            # signed saturation: clamp each dword to [-128, 127]
            m = machine(mod, k={2: 0xFFFF}, zmm={17: packb(OLD), 4: packd(S2)})
            m.step(dec(mod, [98, 178, 126, 74, 33, 225]))
            self.assertEqual([m.xmm[17] >> (8*i) & 0xFF for i in range(16)], [max(-128, min(127, v)) & 0xFF for v in S2])
            # boundaries: 127 stays, 128 clamps to 127, -128 stays, -129 clamps to -128
            m = machine(mod, k={2: 0xFFFF}, zmm={17: packb(OLD), 4: packd([127, 128, -128, -129] + [0] * 12)})
            m.step(dec(mod, [98, 178, 126, 74, 33, 225]))
            self.assertEqual([m.xmm[17] >> (8*i) & 0xFF for i in range(4)], [127, 127, 0x80, 0x80])
            # lone mask bit 15 takes dword 15 saturated, rest zeroed with {z}
            m = machine(mod, k={2: 1 << 15}, zmm={17: packb(OLD), 4: packd(S2)})
            m.step(dec(mod, [98, 178, 126, 202, 33, 225]))
            self.assertEqual(m.xmm[17], (max(-128, min(127, S2[15])) & 0xFF) << (8*15))
            # mask bits above 15 ignored
            m = machine(mod, k={2: 0xFFFF0000}, zmm={17: packb(OLD), 4: packd(S2)})
            m.step(dec(mod, [98, 178, 126, 74, 33, 225]))
            self.assertEqual(m.xmm[17], packb(OLD))
if __name__ == "__main__": unittest.main()
