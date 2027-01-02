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
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
A = [0, 1, 32767, 32768, 65535, 32769, 42, 100, 4660, 32768, 7, 65280, 255, 500, 501, 43690, 21845, 0, 65535, 3, 32768, 32767, 9, 10, 16384, 49152, 255, 256, 36864, 36865, 31, 32]
B = [0, 2, 32768, 32767, 65535, 32768, 42, 99, 4661, 32768, 6, 65280, 256, 501, 500, 43690, 21846, 1, 65534, 3, 32767, 32768, 9, 11, 16385, 49151, 256, 255, 36864, 36864, 32, 31]
def model(a, b, mask, pred):
    out = 0
    for i in range(32):
        hit = (a[i] == b[i], a[i] < b[i], a[i] <= b[i], False, a[i] != b[i], not a[i] < b[i], not a[i] <= b[i], True)[pred]
        if hit and mask >> i & 1: out |= 1 << i
    return out
ALL = (1 << 32) - 1
class MaskedReg512Src1Above15Src2LowDestK(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,243,221,67,62,212,0],2,('x',4),323),([98,243,221,67,62,212,1],2,('x',4),835),([98,243,253,65,62,200,1],1,('x',0),769),([98,211,133,71,62,255,7],7,('x',15),4087),([98,211,149,70,62,233,2],5,('x',9),1494),([98,243,245,69,62,218,4],3,('x',2),2325),([98,211,181,70,62,227,5],4,('x',11),2966),([98,211,205,66,62,246,6],6,('x',14),3426),([98,243,213,66,62,214,3],2,('x',6),1874),([98,211,141,71,62,204,0],1,('x',12),487),([98,211,237,65,62,248,7],7,('x',8),3873),([98,211,165,67,62,223,2],3,('x',15),1459)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpcmpuw", ("k", a), b, 32, cc, 7))
                base = [98,243,221,67,62,212,1]
                bad = []
                for idx, val in [(1,115),(1,179),(1,227),(1,242),(1,244),(2,93),(2,217),(2,220),(2,222),(2,223),(3,195),(3,64),(3,80),(3,72),(3,3),(3,35),(4,63),(5,196),(5,76),(5,212-128),(6,8),(6,255)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for pred in range(8):
                    for mask in [0, ALL, 0xAAAAAAAA, 0x55555555, (1 << 31) | 1, 0xFF, 0xFF << 24]:
                        m = machine(mod, k={2: 0xFFFFFFFF, 3: mask}, zmm={20: pack(A), 4: pack(B)})
                        m.step(dec(mod, [98,243,221,67,62,212,pred]))
                        self.assertEqual(m.k[2], model(A, B, mask, pred), (pred, hex(mask)))
                m = machine(mod, k={7: ALL}, zmm={31: pack(A), 15: pack(B)})
                m.step(dec(mod, [98,211,133,71,62,255,7])); self.assertEqual(m.k[7], ALL)
                m = machine(mod, k={1: 0x55555555}, zmm={16: pack(A), 0: pack(B)})
                m.step(dec(mod, [98,243,253,65,62,200,1])); self.assertEqual(m.k[1], model(A, B, 0x55555555, 1))
                m = machine(mod, k={6: 0xAAAAAAAA}, zmm={29: pack(B), 9: pack(A)})
                m.step(dec(mod, [98,211,149,70,62,233,2])); self.assertEqual(m.k[5], model(B, A, 0xAAAAAAAA, 2))
                m = machine(mod, k={5: ALL}, zmm={17: pack(A), 2: pack(B)})
                m.step(dec(mod, [98,243,245,69,62,218,4])); self.assertEqual(m.k[3], model(A, B, ALL, 4))
    def test_anchors(self):
        want = [0x10488a51, 0x45a33106, 0x55ebbb57, 0x0, 0xefb775ae, 0xba5ccef9, 0xaa1444a8, 0xffffffff]
        for mod in MODULES:
            for pred in range(8):
                m = machine(mod, k={3: ALL}, zmm={20: pack(A), 4: pack(B)})
                m.step(dec(mod, [98,243,221,67,62,212,pred]))
                self.assertEqual(m.k[2], want[pred], pred)
            m = machine(mod, k={2: ALL, 3: 0}, zmm={20: pack(A), 4: pack(B)})
            m.step(dec(mod, [98,243,221,67,62,212,7])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={3: 1 << 31}, zmm={20: pack(A), 4: pack(B)})
            m.step(dec(mod, [98,243,221,67,62,212,6])); self.assertEqual(m.k[2], 1 << 31)
            m = machine(mod, k={3: ALL}, zmm={20: pack([0x8000] + [0] * 31), 4: pack([0x7FFF] + [0] * 31)})
            m.step(dec(mod, [98,243,221,67,62,212,1])); self.assertEqual(m.k[2] & 1, 0)
            m.step(dec(mod, [98,243,221,67,62,212,5])); self.assertEqual(m.k[2] & 1, 1)
if __name__ == "__main__": unittest.main()
