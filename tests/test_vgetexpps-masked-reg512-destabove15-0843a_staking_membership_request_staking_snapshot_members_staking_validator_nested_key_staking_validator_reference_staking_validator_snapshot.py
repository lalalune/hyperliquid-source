import struct, sys, unittest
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
BITS = 32; LANES = 16; LMASK = (1 << BITS) - 1
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & LMASK) << (BITS * i)
    return out
S1 = [1098907648, 3212836864, 2, 4290772992, 1048576000, 3296722944, 4194304, 1069547520, 2147483648, 2139095040, 3208642560, 1199570944, 1, 0, 8388608, 3225419776]
S2 = [0, 2147483648, 2139095040, 4286578688, 2143289344, 1065353216, 1073741824, 1056964608, 3238002688, 1080872141, 3184315597, 2139095039, 8388608, 1, 32768, 2155872255]
OLD = [1091567616, 3239575552, 1090781184, 3238002688, 1088421888, 3234856960, 1085276160, 3231711232, 1082654720, 3228565504, 1073741824, 3214934016, 1056964608, 3204448256, 1093664768, 3242721280]
import math as _math
def _getexp(bits32):
    f = struct.unpack('<f', struct.pack('<I', bits32 & 0xFFFFFFFF))[0]
    if _math.isnan(f) or _math.isinf(f): r = _math.inf
    elif f == 0.0: r = -_math.inf
    else: r = float(_math.frexp(abs(f))[1] - 1)
    return struct.unpack('<I', struct.pack('<f', r))[0]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(LANES):
        if mask >> lane & 1: out.append(_getexp(s2[lane]))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [([98, 226, 125, 74, 66, 204], 17, ('x', 4), 2, 6), ([98, 226, 125, 202, 66, 204], 17, ('x', 4), 10, 6), ([98, 34, 125, 207, 66, 252], 31, ('x', 20), 15, 6), ([98, 226, 125, 73, 66, 192], 16, ('x', 0), 1, 6), ([98, 130, 125, 74, 66, 207], 17, ('x', 31), 2, 6), ([98, 34, 125, 75, 66, 192], 24, ('x', 16), 3, 6), ([98, 66, 125, 205, 66, 201], 25, ('x', 9), 13, 6), ([98, 162, 125, 78, 66, 225], 20, ('x', 17), 6, 6), ([98, 162, 125, 74, 66, 201], 17, ('x', 17), 2, 6), ([98, 2, 125, 76, 66, 244], 30, ('x', 28), 4, 6)]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vgetexpps", ("x", a), b, 64, cc, size))
                base = [98, 226, 125, 74, 66, 204]
                bad = []
                for idx, val in [(1, 224), (1, 225), (1, 227), (1, 242), (2, 253), (2, 121), (2, 124), (2, 126), (2, 127), (2, 117), (2, 61), (2, 5), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (3, 66), (4, 67), (4, 65), (4, 0), (4, 40), (5, 12), (5, 76), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 43690, 21845, 32769, 15420, 131071, 16777215]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 226, 125, 74, 66, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 226, 125, 202, 66, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xb0b0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 162, 125, 74, 66, 201]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xb0b0, 0))
                m = machine(mod, k={5: 0xc0c0}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 66, 125, 205, 66, 201]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xc0c0, 1))
                m = machine(mod, k={7: 0xf0f0}, zmm={31: pack(OLD), 16: pack(S1), 20: pack(S1)})
                m.step(dec(mod, [98, 34, 125, 207, 66, 252]))
                self.assertEqual(m.zmm[31], model(S1, S1, OLD, 0xf0f0, 1))
if __name__ == "__main__": unittest.main()
