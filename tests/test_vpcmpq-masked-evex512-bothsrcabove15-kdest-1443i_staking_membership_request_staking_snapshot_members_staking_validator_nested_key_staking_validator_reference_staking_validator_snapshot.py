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
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out
S1 = [0, 18446744073709551615, 1, 9223372036854775808, 9223372036854775807, 5, 18446744073709551611, 42]
S2 = [0, 0, 18446744073709551615, 9223372036854775807, 9223372036854775808, 5, 5, 43]
def s64(v): return v - (1 << 64) if v >> 63 else v
def model(mask, old, pred):
    out = 0
    for lane in range(8):
        if mask >> lane & 1:
            x, y = s64(S1[lane]), s64(S2[lane])
            bit = (x == y, x < y, x <= y, False, x != y, x >= y, x > y, True)[pred & 7]
        else:
            bit = old >> lane & 1
        if bit: out |= 1 << lane
    return out
class MaskedReg512BothSrcAbove15Kdest(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 179, 245, 66, 31, 202, 0], 1, ('x', 18), 138, 7), ([98, 179, 245, 66, 31, 202, 1], 1, ('x', 18), 394, 7), ([98, 179, 133, 65, 31, 248, 7], 7, ('x', 16), 2041, 7), ([98, 147, 253, 71, 31, 199, 2], 0, ('x', 31), 647, 7), ([98, 179, 181, 67, 31, 212, 5], 2, ('x', 20), 1483, 7), ([98, 179, 245, 67, 31, 217, 4], 3, ('x', 17), 1163, 7), ([98, 147, 221, 70, 31, 237, 248], 5, ('x', 29), 63654, 7), ([98, 179, 157, 69, 31, 227, 3], 4, ('x', 19), 997, 7), ([98, 179, 141, 68, 31, 245, 6], 6, ('x', 21), 1780, 7), ([98, 179, 229, 65, 31, 214, 255], 2, ('x', 22), 65433, 7), ([98, 179, 253, 66, 31, 192, 1], 0, ('x', 16), 386, 7), ([98, 147, 133, 71, 31, 255, 2], 7, ('x', 31), 767, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpcmpq", ("k", a), b, 8, cc, size))
                base = [98, 179, 245, 66, 31, 202, 0]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 178), (1, 51), (1, 163), (1, 243), (2, 117), (2, 241), (2, 244), (2, 246), (2, 247), (3, 2), (3, 34), (3, 98), (3, 64), (3, 82), (3, 74), (3, 194), (4, 30), (4, 29), (4, 0), (4, 255), (5, 10), (5, 74), (5, 138)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for pred in range(8):
                    raw = list([98, 179, 245, 66, 31, 202, 0]); raw[6] = pred
                    for mask in [0, 255, 170, 85, 129, 60, 4351, 52]:
                        old = 0xBEEF | (0xFF << 16)
                        m = machine(mod, k={1: old, 2: mask}, zmm={17: pack(S1), 18: pack(S2)})
                        m.step(dec(mod, raw))
                        self.assertEqual(m.k[1], model(mask, old, pred), (pred, hex(mask)))
                # imm8[7:3] ignored: 0xF8 behaves as predicate 0
                m = machine(mod, k={5: 0xFF, 6: 0xFF}, zmm={20: pack(S1), 29: pack(S2)})
                m.step(dec(mod, [98, 147, 221, 70, 31, 237, 248]))
                self.assertEqual(m.k[5], model(0xFF, 0xFF, 0))
                # alias kdest == writemask, src1 == src2
                m = machine(mod, k={3: 0xAA}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 179, 245, 67, 31, 217, 4]))
                # src1==src2 so neq is false on masked lanes; unmasked lanes merge old 0 bits
                self.assertEqual(m.k[3], 0)
                # extremes k7{k1} zmm31,zmm16 pred7 and k0{k7} zmm16,zmm31 pred2
                m = machine(mod, k={7: 0x34, 1: 0xF0}, zmm={31: pack(S1), 16: pack(S2)})
                m.step(dec(mod, [98, 179, 133, 65, 31, 248, 7]))
                self.assertEqual(m.k[7], model(0xF0, 0x34, 7))
                m = machine(mod, k={0: 0x0F, 7: 0xF0}, zmm={16: pack(S1), 31: pack(S2)})
                m.step(dec(mod, [98, 147, 253, 71, 31, 199, 2]))
                self.assertEqual(m.k[0], model(0xF0, 0x0F, 2))
    def test_anchors(self):
        for mod in MODULES:
            # mask 0 merges: old kdest low 8 kept, bits above 7 zeroed
            m = machine(mod, k={1: 0xABCD | (0xFF << 16), 2: 0}, zmm={17: pack(S1), 18: pack(S2)})
            m.step(dec(mod, [98, 179, 245, 66, 31, 202, 0]))
            self.assertEqual(m.k[1], 0xCD)
            # full mask pred0 eq: lanes 0,5 equal
            m = machine(mod, k={1: 0, 2: 0xFF}, zmm={17: pack(S1), 18: pack(S2)})
            m.step(dec(mod, [98, 179, 245, 66, 31, 202, 0]))
            self.assertEqual(m.k[1], sum(1 << i for i in (0, 5)))
            # pred3 false with full mask clears, pred7 true sets all 8
            raw = list([98, 179, 245, 66, 31, 202, 0]); raw[6] = 3
            m = machine(mod, k={1: 0xFF, 2: 0xFF}, zmm={17: pack(S1), 18: pack(S2)})
            m.step(dec(mod, raw)); self.assertEqual(m.k[1], 0)
            raw[6] = 7
            m = machine(mod, k={1: 0, 2: 0xFF}, zmm={17: pack(S1), 18: pack(S2)})
            m.step(dec(mod, raw)); self.assertEqual(m.k[1], 0xFF)
if __name__ == "__main__": unittest.main()
