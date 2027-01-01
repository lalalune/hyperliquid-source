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
def machine(mod, zmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (zmm or {}).items():
        m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    return m
B1 = [0, 255, 1, 254, 17, 99, 128, 64, 255, 255, 255, 255, 255, 255, 255, 255, 0, 7, 14, 21, 28, 35, 42, 49, 56, 63, 70, 77, 84, 91, 98, 105, 112, 119, 126, 133, 140, 147, 154, 161, 168, 175, 182, 189, 196, 203, 210, 217, 224, 231, 238, 245, 252, 3, 10, 17, 24, 31, 38, 45, 52, 59, 66, 73]
B2 = [255, 0, 254, 1, 200, 3, 127, 192, 0, 0, 0, 0, 0, 0, 0, 0, 255, 250, 245, 240, 235, 230, 225, 220, 215, 210, 205, 200, 195, 190, 185, 180, 175, 170, 165, 160, 155, 150, 145, 140, 135, 130, 125, 120, 115, 110, 105, 100, 95, 90, 85, 80, 75, 70, 65, 60, 55, 50, 45, 40, 35, 30, 25, 20]
def packb(bs):
    o = 0
    for i, v in enumerate(bs): o |= v << (8 * i)
    return o
def model(a, b):
    out = 0
    for lane in range(8):
        total = sum(abs(a[8*lane+j] - b[8*lane+j]) for j in range(8))
        out |= total << (64 * lane)
    return out
class UnmaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 225, 85, 72, 246, 204], 17, ('x', 4), 80, 6), ([98, 225, 125, 72, 246, 192], 16, ('x', 0), 0, 6), ([98, 33, 93, 64, 246, 248], 31, ('x', 16), 320, 6), ([98, 33, 53, 72, 246, 201], 25, ('x', 17), 144, 6), ([98, 225, 117, 64, 246, 204], 17, ('x', 4), 272, 6), ([98, 161, 85, 72, 246, 201], 17, ('x', 17), 80, 6), ([98, 1, 5, 64, 246, 199], 24, ('x', 31), 496, 6), ([98, 161, 125, 64, 246, 228], 20, ('x', 20), 256, 6), ([98, 1, 101, 72, 246, 244], 30, ('x', 28), 48, 6), ([98, 193, 77, 64, 246, 209], 18, ('x', 9), 352, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpsadbw", ("x", a), b, 64, cc, size))
                base = [98, 225, 85, 72, 246, 204]
                bad = []
                for idx, val in [(1, 224), (1, 226), (1, 227), (1, 241), (2, 213), (2, 81), (2, 84), (2, 86), (2, 87), (3, 8), (3, 40), (3, 104), (3, 73), (3, 74), (3, 79), (3, 200), (3, 88), (4, 247), (4, 245), (4, 219), (4, 0), (5, 12), (5, 76), (5, 140)]:
                    x = list(base); x[idx] = val; bad.append(x)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # base zmm17,zmm5,zmm4; qword1 is max sum 2040, upper 48 zero
                m = machine(mod, zmm={17: (0xFF << 512) | ((1<<512)-1), 5: packb(B1), 4: packb(B2)})
                m.step(dec(mod, [98, 225, 85, 72, 246, 204]))
                exp = model(B1, B2)
                self.assertEqual((exp >> 64) & 0xFFFF, 2040)
                self.assertEqual(m.zmm[17], exp)
                self.assertEqual(m.xmm[17], exp & ((1 << 128) - 1))
                for lane in range(8):
                    self.assertEqual((m.zmm[17] >> (64*lane+16)) & ((1<<48)-1), 0)
                # identical sources -> zero
                m = machine(mod, zmm={17: (1<<512)-1, 5: packb(B1), 4: packb(B1)})
                m.step(dec(mod, [98, 225, 85, 72, 246, 204])); self.assertEqual(m.zmm[17], 0)
                # alias dest=src1 (case 17,17,4): src1=B1 in zmm17, src2=B2 zmm4
                m = machine(mod, zmm={17: packb(B1), 4: packb(B2)})
                m.step(dec(mod, [98, 225, 117, 64, 246, 204])); self.assertEqual(m.zmm[17], exp)
                # alias dest=src2 (case 17,5,17)
                m = machine(mod, zmm={17: packb(B2), 5: packb(B1)})
                m.step(dec(mod, [98, 161, 85, 72, 246, 201])); self.assertEqual(m.zmm[17], exp)
                # dest25 src1=zmm9=B2 src2=zmm17=B1 (abs symmetric)
                m = machine(mod, zmm={25: (1<<512)-1, 9: packb(B2), 17: packb(B1)})
                m.step(dec(mod, [98, 33, 53, 72, 246, 201])); self.assertEqual(m.zmm[25], exp)
                # dest31 src1=zmm20=B1 src2=zmm16=B2; dest16 src1/src2 zmm0
                m = machine(mod, zmm={31: (1<<512)-1, 20: packb(B1), 16: packb(B2)})
                m.step(dec(mod, [98, 33, 93, 64, 246, 248])); self.assertEqual(m.zmm[31], exp)
                m = machine(mod, zmm={16: (1<<512)-1, 0: packb(B1)})
                m.step(dec(mod, [98, 225, 125, 72, 246, 192])); self.assertEqual(m.zmm[16], 0)
if __name__ == "__main__": unittest.main()
