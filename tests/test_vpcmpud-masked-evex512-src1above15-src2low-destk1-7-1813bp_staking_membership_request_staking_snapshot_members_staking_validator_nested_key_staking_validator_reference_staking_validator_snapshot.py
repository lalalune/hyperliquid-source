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
A = [0, 1, 2147483647, 2147483648, 4294967295, 2147483649, 42, 100, 305419896, 2147483648, 7, 4278255360, 255, 500, 501, 2863311530]
B = [0, 2, 2147483648, 2147483647, 4294967295, 2147483648, 42, 99, 305419897, 2147483648, 6, 4278255360, 256, 501, 500, 2863311530]
def model(a, b, mask, pred):
    out = 0
    for i in range(16):
        hit = (a[i] == b[i], a[i] < b[i], a[i] <= b[i], False, a[i] != b[i], not a[i] < b[i], not a[i] <= b[i], True)[pred]
        if hit and mask >> i & 1: out |= 1 << i
    return out
ALL = (1 << 16) - 1
class MaskedReg512Src1Above15Src2LowDestK(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,243,93,67,30,212,0],2,('x',4),323),([98,243,93,67,30,212,1],2,('x',4),835),([98,243,125,65,30,200,1],1,('x',0),769),([98,211,5,71,30,255,7],7,('x',15),4087),([98,211,21,70,30,233,2],5,('x',9),1494),([98,243,117,69,30,218,4],3,('x',2),2325),([98,211,53,70,30,227,5],4,('x',11),2966),([98,211,77,66,30,246,6],6,('x',14),3426),([98,243,85,66,30,214,3],2,('x',6),1874),([98,211,13,71,30,204,0],1,('x',12),487),([98,211,109,65,30,248,7],7,('x',8),3873),([98,211,37,67,30,223,2],3,('x',15),1459)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpcmpud", ("k", a), b, 16, cc, 7))
                base = [98,243,93,67,30,212,1]
                bad = []
                for idx, val in [(1,115),(1,179),(1,227),(1,242),(1,244),(2,221),(2,92),(2,94),(2,95),(2,89),(3,195),(3,64),(3,80),(3,72),(3,3),(3,35),(4,31),(4,62),(5,196),(5,76),(5,212-128),(6,8),(6,255)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for pred in range(8):
                    for mask in [0, ALL, 0xAAAA, 0x5555, (1 << 15) | 1, 0xFF, 0xFF << 8]:
                        m = machine(mod, k={2: 0xFFFF, 3: mask}, zmm={20: pack(A), 4: pack(B)})
                        m.step(dec(mod, [98,243,93,67,30,212,pred]))
                        self.assertEqual(m.k[2], model(A, B, mask, pred), (pred, hex(mask)))
                m = machine(mod, k={7: ALL}, zmm={31: pack(A), 15: pack(B)})
                m.step(dec(mod, [98,211,5,71,30,255,7])); self.assertEqual(m.k[7], ALL)
                m = machine(mod, k={1: 0x5555}, zmm={16: pack(A), 0: pack(B)})
                m.step(dec(mod, [98,243,125,65,30,200,1])); self.assertEqual(m.k[1], model(A, B, 0x5555, 1))
                m = machine(mod, k={6: 0xAAAA}, zmm={29: pack(B), 9: pack(A)})
                m.step(dec(mod, [98,211,21,70,30,233,2])); self.assertEqual(m.k[5], model(B, A, 0xAAAA, 2))
                m = machine(mod, k={5: ALL}, zmm={17: pack(A), 2: pack(B)})
                m.step(dec(mod, [98,243,117,69,30,218,4])); self.assertEqual(m.k[3], model(A, B, ALL, 4))
    def test_anchors(self):
        want = [0x8a51, 0x3106, 0xbb57, 0x0, 0x75ae, 0xcef9, 0x44a8, 0xffff]
        for mod in MODULES:
            for pred in range(8):
                m = machine(mod, k={3: ALL}, zmm={20: pack(A), 4: pack(B)})
                m.step(dec(mod, [98,243,93,67,30,212,pred]))
                self.assertEqual(m.k[2], want[pred], pred)
            m = machine(mod, k={2: ALL, 3: 0}, zmm={20: pack(A), 4: pack(B)})
            m.step(dec(mod, [98,243,93,67,30,212,7])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={3: 1 << 15}, zmm={20: pack(A), 4: pack(B)})
            m.step(dec(mod, [98,243,93,67,30,212,2])); self.assertEqual(m.k[2], 1 << 15)
            m = machine(mod, k={3: ALL}, zmm={20: pack([0x80000000] + [0] * 15), 4: pack([0x7FFFFFFF] + [0] * 15)})
            m.step(dec(mod, [98,243,93,67,30,212,1])); self.assertEqual(m.k[2] & 1, 0)
            m.step(dec(mod, [98,243,93,67,30,212,5])); self.assertEqual(m.k[2] & 1, 1)
if __name__ == "__main__": unittest.main()
