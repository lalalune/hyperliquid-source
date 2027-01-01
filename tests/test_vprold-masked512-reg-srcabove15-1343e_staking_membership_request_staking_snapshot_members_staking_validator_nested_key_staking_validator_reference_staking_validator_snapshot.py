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
def packd(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
S1 = [2147483649, 4294967295, 0, 1, 305419896, 3735928559, 2147483647, 2147483648, 2863311530, 1431655765, 65535, 4294901760, 16909060, 4042322160, 252645135, 42]
S2 = [2654435769, 1013904242, 3668340011, 2027808484, 387276957, 3041712726, 1401181199, 4055616968, 2415085441, 774553914, 3428989683, 1788458156, 147926629, 2802362398, 1161830871, 3816266640]
OLD = [2779054080, 3065385233, 3351716386, 3638047539, 3924378692, 4210709845, 202073702, 488404855, 774736008, 1061067161, 1347398314, 1633729467, 1920060620, 2206391773, 2492722926, 2779054079]
def rol(v, c):
    c &= 31
    return ((v << c) | (v >> (32 - c))) & 0xFFFFFFFF if c else v & 0xFFFFFFFF
def model(src, old, mask, z, imm):
    out = []
    for i in range(16):
        if mask >> i & 1: out.append(rol(src[i], imm))
        elif z: out.append(0)
        else: out.append(old[i])
    return packd(out)
class MaskedReg512SrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 117, 74, 114, 201, 5], 1, ('x', 17), 82, 7), ([98, 177, 117, 202, 114, 201, 5], 1, ('x', 17), 90, 7), ([98, 177, 125, 73, 114, 200, 0], 0, ('x', 16), 1, 7), ([98, 145, 69, 207, 114, 201, 31], 7, ('x', 25), 511, 7), ([98, 145, 5, 75, 114, 200, 32], 15, ('x', 24), 515, 7), ([98, 177, 61, 204, 114, 204, 255], 8, ('x', 20), 4092, 7), ([98, 177, 101, 77, 114, 202, 1], 3, ('x', 18), 21, 7), ([98, 145, 29, 206, 114, 206, 17], 12, ('x', 30), 286, 7), ([98, 177, 109, 74, 114, 207, 30], 2, ('x', 23), 482, 7), ([98, 177, 53, 201, 114, 200, 63], 9, ('x', 16), 1017, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vprold", ("x", a), b, 64, cc, size))
                base = [98, 177, 117, 74, 114, 201, 5]
                bad = []
                for idx, val in [(1, 176), (1, 178), (1, 179), (1, 241), (1, 49), (1, 161), (1, 185), (1, 181), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (3, 66), (4, 113), (4, 115), (4, 20), (4, 0), (4, 255), (5, 9), (5, 73), (5, 137), (5, 193), (5, 209), (5, 249)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 43690, 21845, 32769, 15420, 131071, 1048575, 5, 65280, 4294901760]:
                    m = machine(mod, k={2: mask}, zmm={1: packd(OLD), 17: packd(S2)})
                    m.step(dec(mod, [98, 177, 117, 74, 114, 201, 5]))
                    self.assertEqual(m.zmm[1], model(S2, OLD, mask, 0, 5), hex(mask))
                    self.assertEqual(m.xmm[1], model(S2, OLD, mask, 0, 5) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={1: packd(OLD), 17: packd(S2)})
                    m.step(dec(mod, [98, 177, 117, 202, 114, 201, 5]))
                    self.assertEqual(m.zmm[1], model(S2, OLD, mask, 1, 5), hex(mask))
                for imm in (0, 1, 7, 16, 31, 32, 33, 63, 64, 127, 255, 0xE0, 0xFF):
                    raw = list([98, 177, 117, 74, 114, 201, 5]); raw[6] = imm
                    m = machine(mod, k={2: 0xFFFF}, zmm={1: packd(OLD), 17: packd(S1)})
                    m.step(dec(mod, raw))
                    self.assertEqual(m.zmm[1], model(S1, OLD, 0xFFFF, 0, imm), hex(imm))
                m = machine(mod, k={7: 0xF0F0}, zmm={7: packd(OLD), 25: packd(S1)})
                m.step(dec(mod, [98, 145, 69, 207, 114, 201, 31]))
                self.assertEqual(m.zmm[7], model(S1, OLD, 0xF0F0, 1, 31))
                m = machine(mod, k={1: 0x3C3C}, zmm={0: packd(OLD), 16: packd(S1)})
                m.step(dec(mod, [98, 177, 125, 73, 114, 200, 0]))
                self.assertEqual(m.zmm[0], model(S1, OLD, 0x3C3C, 0, 0))
                m = machine(mod, k={3: 0x8181}, zmm={15: packd(OLD), 24: packd(S2)})
                m.step(dec(mod, [98, 145, 5, 75, 114, 200, 32]))
                self.assertEqual(m.zmm[15], model(S2, OLD, 0x8181, 0, 32))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFFFF}, zmm={1: packd(OLD), 17: packd([0x80000001] + [0]*15)})
            m.step(dec(mod, [98, 177, 117, 74, 114, 201, 5]))
            self.assertEqual(m.zmm[1] & 0xFFFFFFFF, rol(0x80000001, 5))
            m = machine(mod, k={2: 1 << 15}, zmm={1: packd(OLD), 17: packd(S2)})
            m.step(dec(mod, [98, 177, 117, 202, 114, 201, 5]))
            self.assertEqual(m.zmm[1], rol(S2[15], 5) << (32*15))
            m = machine(mod, k={2: 0xFFFF0000}, zmm={1: packd(OLD), 17: packd(S2)})
            m.step(dec(mod, [98, 177, 117, 74, 114, 201, 5]))
            self.assertEqual(m.zmm[1], packd(OLD))
if __name__ == "__main__": unittest.main()
