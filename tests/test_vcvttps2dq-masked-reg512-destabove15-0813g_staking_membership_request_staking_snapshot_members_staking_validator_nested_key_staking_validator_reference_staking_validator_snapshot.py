import math, struct, sys, unittest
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
S1 = [1075838976, 3223322624, 1232348168, 3184315597, 1078530000, 3226013648, 2139095040, 2143289344, 1325400063, 3472883712, 1199570918, 3347054566, 786163455, 2933647103, 1109917696, 3257401344]
S2 = [1072902963, 3220386611, 1056964608, 3204448256, 1123516416, 3296120832, 2143289344, 4286578688, 1900671690, 4048155338, 3472883712, 1325400063, 1325400064, 3472883713, 0, 3211159142]
OLD = [1091567616, 3239575552, 1090781184, 3238002688, 1088421888, 3234856960, 1085276160, 3231711232, 1082654720, 3228565504, 1073741824, 3214934016, 1056964608, 3204448256, 1093664768, 3242721280]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(LANES):
        if mask >> lane & 1:
            _f = struct.unpack('<f', struct.pack('<I', s2[lane] & 0xFFFFFFFF))[0]
            _t = int(_f) if math.isfinite(_f) else None
            out.append((_t & 0xFFFFFFFF) if (_t is not None and -2147483648 <= _t <= 2147483647) else 0x80000000)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [([98, 225, 126, 74, 91, 204], 17, ('x', 4), 2, 6), ([98, 225, 126, 202, 91, 204], 17, ('x', 4), 10, 6), ([98, 33, 126, 207, 91, 252], 31, ('x', 20), 15, 6), ([98, 225, 126, 73, 91, 192], 16, ('x', 0), 1, 6), ([98, 129, 126, 74, 91, 207], 17, ('x', 31), 2, 6), ([98, 33, 126, 75, 91, 192], 24, ('x', 16), 3, 6), ([98, 65, 126, 205, 91, 201], 25, ('x', 9), 13, 6), ([98, 161, 126, 78, 91, 225], 20, ('x', 17), 6, 6), ([98, 161, 126, 74, 91, 201], 17, ('x', 17), 2, 6), ([98, 1, 126, 76, 91, 244], 30, ('x', 28), 4, 6)]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vcvttps2dq", ("x", a), b, 64, cc, size))
                base = [98, 225, 126, 74, 91, 204]
                bad = []
                for idx, val in [(1, 224), (1, 226), (1, 227), (1, 241), (2, 254), (2, 122), (2, 124), (2, 125), (2, 127), (2, 118), (2, 62), (2, 6), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (3, 66), (4, 90), (4, 92), (4, 88), (4, 0), (5, 12), (5, 76), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 43690, 21845, 32769, 15420, 131071, 16777215]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 225, 126, 74, 91, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 225, 126, 202, 91, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xb0b0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 161, 126, 74, 91, 201]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xb0b0, 0))
                m = machine(mod, k={5: 0xc0c0}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 65, 126, 205, 91, 201]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xc0c0, 1))
                m = machine(mod, k={7: 0xf0f0}, zmm={31: pack(OLD), 16: pack(S1), 20: pack(S1)})
                m.step(dec(mod, [98, 33, 126, 207, 91, 252]))
                self.assertEqual(m.zmm[31], model(S1, S1, OLD, 0xf0f0, 1))
if __name__ == "__main__": unittest.main()
