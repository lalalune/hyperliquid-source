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
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << 32) - 1)) << (32 * i)
    return out
SRC = [2143289344, 2139095041, 0, 2147483648, 2139095040, 4286578688, 1, 2147483649, 3217031168, 1069547520, 4290847557, 4288675840, 8388607, 3221225472, 1073741824, 2155872255]
CLS = [0, 7, 1, 2, 3, 4, 5, 5, 6, -1, 0, 7, 5, 6, -1, 5]
def model(old, mask, imm):
    out = old & 0xFFFF
    for lane in range(16):
        if mask >> lane & 1:
            if CLS[lane] >= 0 and (imm >> CLS[lane] & 1): out |= 1 << lane
            else: out &= ~(1 << lane)
    return out & 0xFFFF
class MaskedReg512SrcAbove15KDest(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 179, 125, 74, 102, 209, 90], 2, ('x', 17), 722, 7), ([98, 179, 125, 74, 102, 210, 90], 2, ('x', 18), 722, 7), ([98, 147, 125, 79, 102, 255, 255], 7, ('x', 31), 2047, 7), ([98, 179, 125, 73, 102, 200, 0], 1, ('x', 16), 1, 7), ([98, 179, 125, 77, 102, 218, 129], 3, ('x', 18), 1037, 7), ([98, 179, 125, 78, 102, 228, 66], 4, ('x', 20), 534, 7), ([98, 147, 125, 75, 102, 237, 24], 5, ('x', 29), 195, 7), ([98, 147, 125, 76, 102, 240, 126], 6, ('x', 24), 1012, 7), ([98, 147, 125, 79, 102, 207, 165], 1, ('x', 31), 1327, 7), ([98, 179, 125, 73, 102, 248, 60], 7, ('x', 16), 481, 7), ([98, 179, 125, 75, 102, 213, 153], 2, ('x', 21), 1227, 7), ([98, 179, 125, 74, 102, 222, 36], 3, ('x', 22), 290, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vfpclassps", ("k", a), b, 16, cc, size))
                base = [98, 179, 125, 74, 102, 209, 90]
                bad = []
                for idx, val in [(1, 243), (1, 51), (1, 163), (1, 178), (1, 177), (1, 183), (1, 187), (2, 253), (2, 117), (2, 126), (2, 127), (2, 109), (2, 121), (3, 202), (3, 10), (3, 106), (3, 90), (3, 66), (3, 72), (4, 101), (4, 103), (4, 0), (4, 255), (5, 81), (5, 145), (5, 193), (5, 193)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in [0, 255, 0x5A, 0x81, 0x01, 0x80, 0x20, 0x40, 0x3C, 0xA5]:
                    for mask in [0, 65535, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x3C3C]:
                        m = machine(mod, k={2: mask, 3: 0xBEEF}, zmm={17: pack(SRC)})
                        # dest k3, writemask k2, imm: encode via k3{k2},zmm17,imm
                        raw = [98, 179, 125, 74, 102, 217, imm]
                        m.step(dec(mod, raw))
                        self.assertEqual(m.k[3], model(0xBEEF, mask, imm), (hex(imm), hex(mask)))
                        self.assertEqual(m.k[2], mask)
                # dest equals writemask: mask read before write
                m = machine(mod, k={2: 0xAAAA}, zmm={17: pack(SRC)})
                m.step(dec(mod, [98, 179, 125, 74, 102, 209, 0xFF]))
                self.assertEqual(m.k[2], model(0xAAAA, 0xAAAA, 0xFF))
                m = machine(mod, k={7: 65535}, zmm={31: pack(SRC)})
                m.step(dec(mod, [98, 147, 125, 79, 102, 255, 255]))
                self.assertEqual(m.k[7], model(65535, 65535, 255))
                m = machine(mod, k={1: 0x5555}, zmm={16: pack(SRC)})
                m.step(dec(mod, [98, 179, 125, 73, 102, 200, 0]))
                self.assertEqual(m.k[1], model(0x5555, 0x5555, 0))
                m = machine(mod, k={5: 0xAAAA, 3: 0x1234}, zmm={18: pack(SRC)})
                m.step(dec(mod, [98, 179, 125, 77, 102, 218, 129]))
                self.assertEqual(m.k[3], model(0x1234, 0xAAAA, 0x81))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 65535, 3: 0}, zmm={17: pack(SRC)})
            m.step(dec(mod, [98, 179, 125, 74, 102, 217, 255]))
            # all classes enabled: every lane except positive finite lanes 9 and 14
            self.assertEqual(m.k[3], 0xFFFF & ~((1 << 9) | (1 << 14)))
            m = machine(mod, k={2: 65535, 3: 0xFFFF}, zmm={17: pack(SRC)})
            m.step(dec(mod, [98, 179, 125, 74, 102, 217, 0]))
            self.assertEqual(m.k[3], 0)
            for bit, lanes in [(0, [0, 10]), (1, [2]), (2, [3]), (3, [4]), (4, [5]), (5, [6, 7, 12, 15]), (6, [8, 13]), (7, [1, 11])]:
                m = machine(mod, k={2: 65535, 3: 0}, zmm={17: pack(SRC)})
                m.step(dec(mod, [98, 179, 125, 74, 102, 217, 1 << bit]))
                self.assertEqual(m.k[3], sum(1 << i for i in lanes), bit)
            m = machine(mod, k={2: 0, 3: 0xBEEF}, zmm={17: pack(SRC)})
            m.step(dec(mod, [98, 179, 125, 74, 102, 217, 255])); self.assertEqual(m.k[3], 0xBEEF)
            m = machine(mod, k={2: 32768, 3: 0}, zmm={17: pack(SRC)})
            m.step(dec(mod, [98, 179, 125, 74, 102, 217, 32]))
            self.assertEqual(m.k[3], 32768)
if __name__ == "__main__": unittest.main()
