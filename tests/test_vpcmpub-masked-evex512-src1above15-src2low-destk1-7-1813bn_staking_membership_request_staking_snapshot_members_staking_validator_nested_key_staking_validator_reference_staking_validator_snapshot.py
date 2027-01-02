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
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out
A = [0, 1, 127, 128, 255, 129, 42, 100, 70, 128, 7, 254, 15, 200, 201, 170, 85, 0, 255, 3, 128, 127, 9, 10, 64, 192, 15, 16, 144, 145, 31, 32, 33, 250, 2, 99, 128, 255, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 200, 100, 50, 60, 70, 80, 90, 110, 120, 130, 140, 152]
B = [0, 2, 128, 127, 255, 128, 42, 99, 71, 128, 6, 254, 16, 201, 200, 170, 86, 1, 254, 3, 127, 128, 9, 11, 65, 191, 16, 15, 144, 144, 32, 31, 32, 251, 2, 98, 129, 254, 17, 19, 19, 21, 21, 23, 23, 25, 25, 27, 27, 29, 29, 31, 199, 101, 50, 61, 69, 81, 89, 111, 119, 131, 139, 151]
def model(a, b, mask, pred):
    out = 0
    for i in range(64):
        hit = (a[i] == b[i], a[i] < b[i], a[i] <= b[i], False, a[i] != b[i], not a[i] < b[i], not a[i] <= b[i], True)[pred]
        if hit and mask >> i & 1: out |= 1 << i
    return out
ALL = (1 << 64) - 1
class MaskedReg512Src1Above15Src2LowDestK(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,243,93,67,62,212,0],2,('x',4),323),([98,243,93,67,62,212,1],2,('x',4),835),([98,243,125,65,62,200,1],1,('x',0),769),([98,211,5,71,62,255,7],7,('x',15),4087),([98,211,21,70,62,233,2],5,('x',9),1494),([98,243,117,69,62,218,4],3,('x',2),2325),([98,211,53,70,62,227,5],4,('x',11),2966),([98,211,77,66,62,246,6],6,('x',14),3426),([98,243,85,66,62,214,3],2,('x',6),1874),([98,211,13,71,62,204,0],1,('x',12),487),([98,211,109,65,62,248,7],7,('x',8),3873),([98,211,37,67,62,223,2],3,('x',15),1459)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpcmpub", ("k", a), b, 64, cc, 7))
                base = [98,243,93,67,62,212,1]
                bad = []
                for idx, val in [(1,115),(1,179),(1,227),(1,242),(1,244),(2,221),(2,89),(2,92),(2,94),(2,95),(3,195),(3,64),(3,80),(3,72),(3,3),(3,35),(4,63),(5,196),(5,76),(5,212-128),(6,8),(6,255)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for pred in range(8):
                    for mask in [0, ALL, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, (1 << 63) | 1, 0xFF, 0xFF << 56]:
                        m = machine(mod, k={2: 0xFFFFFFFFFFFFFFFF, 3: mask}, zmm={20: pack(A), 4: pack(B)})
                        m.step(dec(mod, [98,243,93,67,62,212,pred]))
                        self.assertEqual(m.k[2], model(A, B, mask, pred), (pred, hex(mask)))
                m = machine(mod, k={7: ALL}, zmm={31: pack(A), 15: pack(B)})
                m.step(dec(mod, [98,211,5,71,62,255,7])); self.assertEqual(m.k[7], ALL)
                m = machine(mod, k={1: 0x5555555555555555}, zmm={16: pack(A), 0: pack(B)})
                m.step(dec(mod, [98,243,125,65,62,200,1])); self.assertEqual(m.k[1], model(A, B, 0x5555555555555555, 1))
                m = machine(mod, k={6: 0xAAAAAAAAAAAAAAAA}, zmm={29: pack(B), 9: pack(A)})
                m.step(dec(mod, [98,211,21,70,62,233,2])); self.assertEqual(m.k[5], model(B, A, 0xAAAAAAAAAAAAAAAA, 2))
                m = machine(mod, k={5: ALL}, zmm={17: pack(A), 2: pack(B)})
                m.step(dec(mod, [98,243,117,69,62,218,4])); self.assertEqual(m.k[3], model(A, B, ALL, 4))
    def test_anchors(self):
        want = [0x45554410488a51, 0x2aaaaa9245a33106, 0x2aefffd655ebbb57, 0x0, 0xffbaaabbefb775ae, 0xd555556dba5ccef9, 0xd5100029aa1444a8, 0xffffffffffffffff]
        for mod in MODULES:
            for pred in range(8):
                m = machine(mod, k={3: ALL}, zmm={20: pack(A), 4: pack(B)})
                m.step(dec(mod, [98,243,93,67,62,212,pred]))
                self.assertEqual(m.k[2], want[pred], pred)
            m = machine(mod, k={2: ALL, 3: 0}, zmm={20: pack(A), 4: pack(B)})
            m.step(dec(mod, [98,243,93,67,62,212,7])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={3: 1 << 63}, zmm={20: pack(A), 4: pack(B)})
            m.step(dec(mod, [98,243,93,67,62,212,6])); self.assertEqual(m.k[2], 1 << 63)
            m = machine(mod, k={3: ALL}, zmm={20: pack([0x80] + [0] * 63), 4: pack([0x7F] + [0] * 63)})
            m.step(dec(mod, [98,243,93,67,62,212,1])); self.assertEqual(m.k[2] & 1, 0)
            m.step(dec(mod, [98,243,93,67,62,212,5])); self.assertEqual(m.k[2] & 1, 1)
if __name__ == "__main__": unittest.main()
