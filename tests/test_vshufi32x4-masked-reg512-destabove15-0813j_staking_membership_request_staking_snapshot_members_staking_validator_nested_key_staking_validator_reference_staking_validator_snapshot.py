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
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
S1 = [2701131776, 2701131777, 2701131778, 2701131779, 2701131780, 2701131781, 2701131782, 2701131783, 2701131784, 2701131785, 2701131786, 2701131787, 2701131788, 2701131789, 2701131790, 2701131791]
S2 = [2986344448, 2986344449, 2986344450, 2986344451, 2986344452, 2986344453, 2986344454, 2986344455, 2986344456, 2986344457, 2986344458, 2986344459, 2986344460, 2986344461, 2986344462, 2986344463]
OLD = [3271557120, 3271557121, 3271557122, 3271557123, 3271557124, 3271557125, 3271557126, 3271557127, 3271557128, 3271557129, 3271557130, 3271557131, 3271557132, 3271557133, 3271557134, 3271557135]
def model(s1, s2, old, mask, z, imm):
    out = []
    for lane in range(16):
        chunk = lane // 4
        sel = imm >> (2 * chunk) & 3
        cand = (s1 if chunk < 2 else s2)[sel * 4 + lane % 4]
        if mask >> lane & 1: out.append(cand)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 227, 85, 74, 67, 204, 27], 17, ('x', 4), 13906, 7), ([98, 227, 85, 202, 67, 204, 27], 17, ('x', 4), 13914, 7), ([98, 35, 93, 199, 67, 252, 228], 31, ('x', 20), 117071, 7), ([98, 227, 125, 73, 67, 192, 0], 16, ('x', 0), 1, 7), ([98, 131, 85, 74, 67, 207, 255], 17, ('x', 31), 130642, 7), ([98, 35, 125, 67, 67, 192, 27], 24, ('x', 16), 14083, 7), ([98, 67, 53, 205, 67, 201, 228], 25, ('x', 9), 116893, 7), ([98, 163, 117, 198, 67, 225, 0], 20, ('x', 17), 286, 7), ([98, 163, 117, 66, 67, 201, 27], 17, ('x', 17), 14098, 7), ([98, 3, 29, 68, 67, 244, 255], 30, ('x', 28), 131012, 7), ([98, 227, 85, 74, 67, 204, 0], 17, ('x', 4), 82, 7), ([98, 227, 85, 74, 67, 204, 255], 17, ('x', 4), 130642, 7), ([98, 227, 85, 74, 67, 204, 228], 17, ('x', 4), 116818, 7), ([98, 227, 117, 66, 67, 204, 228], 17, ('x', 4), 117010, 7), ([98, 163, 85, 202, 67, 201, 27], 17, ('x', 17), 13914, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vshufi32x4", ("x", a), b, 64, cc, size))
                base = [98, 227, 85, 74, 67, 204, 27]
                bad = []
                for idx, val in [(1, 224), (1, 225), (1, 226), (1, 243), (2, 213), (2, 81), (2, 84), (2, 86), (2, 87), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (4, 66), (4, 68), (4, 26), (4, 0), (5, 12), (5, 76), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 43690, 21845, 32769, 15420, 131071, 16777215]:
                    for raw, z, imm0 in (([98, 227, 85, 74, 67, 204, 27], 0, 0x1b), ([98, 227, 85, 202, 67, 204, 27], 1, 0x1b), ([98, 227, 85, 74, 67, 204, 0], 0, 0x00), ([98, 227, 85, 74, 67, 204, 255], 0, 0xff), ([98, 227, 85, 74, 67, 204, 228], 0, 0xe4)):
                        m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                        m.step(dec(mod, raw))
                        self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, z, imm0), (hex(mask), z, imm0))
                        self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, z, imm0) & ((1 << 128) - 1))
                # alias dest=src1=src2=17, imm=0x1b
                m = machine(mod, k={2: 0xB0B0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 163, 117, 66, 67, 201, 27]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xB0B0, 0, 0x1b))
                # alias dest=src1=17, src2=4, imm=0xe4
                m = machine(mod, k={2: 0x5A5A}, zmm={17: pack(S1), 4: pack(S2)})
                m.step(dec(mod, [98, 227, 117, 66, 67, 204, 228]))
                self.assertEqual(m.zmm[17], model(S1, S2, S1, 0x5A5A, 0, 0xe4))
                # alias dest=src2=17, src1=5, zeroing, imm=0x1b
                m = machine(mod, k={2: 0xA5A5}, zmm={17: pack(S2), 5: pack(S1)})
                m.step(dec(mod, [98, 163, 85, 202, 67, 201, 27]))
                self.assertEqual(m.zmm[17], model(S1, S2, S2, 0xA5A5, 1, 0x1b))
                # dest25 src1=src2=9, k5, zeroing, imm=0xe4
                m = machine(mod, k={5: 0xC0C0}, zmm={25: pack(OLD), 9: pack(S1)})
                m.step(dec(mod, [98, 67, 53, 205, 67, 201, 228]))
                self.assertEqual(m.zmm[25], model(S1, S1, OLD, 0xC0C0, 1, 0xe4))
                # dest31 src1=src2=20, k7, zeroing, imm=0xe4
                m = machine(mod, k={7: 0xF0F0}, zmm={31: pack(OLD), 20: pack(S1)})
                m.step(dec(mod, [98, 35, 93, 199, 67, 252, 228]))
                self.assertEqual(m.zmm[31], model(S1, S1, OLD, 0xF0F0, 1, 0xe4))
                # dest16 src1=src2=0, k1, merging, imm=0x00
                m = machine(mod, k={1: 0x00FF}, zmm={16: pack(OLD), 0: pack(S2)})
                m.step(dec(mod, [98, 227, 125, 73, 67, 192, 0]))
                self.assertEqual(m.zmm[16], model(S2, S2, OLD, 0x00FF, 0, 0x00))
if __name__ == "__main__": unittest.main()
