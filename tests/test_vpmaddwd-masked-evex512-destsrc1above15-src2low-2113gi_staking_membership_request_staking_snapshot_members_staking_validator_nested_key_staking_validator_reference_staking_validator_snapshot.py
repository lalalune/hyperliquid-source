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
def pack16(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
def pack32(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
A = [1,2,-1,2,-32768,-32768,32767,32767,100,-200,0,12345,-32768,1,30000,-30000,7,-7,1000,1000,-1000,2000,32767,-32768,123,-456,789,-1011,20000,20000,-20000,-20000]
A2 = [5,-5,32767,1,-32768,0,100,100,-100,-100,2000,-2000,1,1,-1,-1,30000,30000,-30000,30000,0,0,32767,32767,-32768,32767,42,-42,10000,-10000,10000,10000]
B = [3,4,3,-4,-32768,-32768,32767,32767,-50,25,999,2,32767,-1,2,2,-7,7,1000,-1000,2000,1000,-32768,32767,-456,123,-1011,789,-20000,20000,-20000,20000]
OLD = [0xA0000000 + i for i in range(16)]
def model(a, b, old, mask, z):
    lanes = []
    for i in range(16):
        if mask >> i & 1:
            lanes.append((a[2*i]*b[2*i] + a[2*i+1]*b[2*i+1]) & 0xFFFFFFFF)
        elif z:
            lanes.append(0)
        else:
            lanes.append(old[i])
    return pack32(lanes)
ALL = (1 << 16) - 1
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,225,85,67,245,228],20,('x',4),339),([98,225,85,195,245,228],20,('x',4),347),([98,225,125,65,245,192],16,('x',0),257),([98,65,5,199,245,255],31,('x',15),511),([98,65,21,69,245,201],25,('x',9),469),([98,193,117,194,245,214],18,('x',14),282),([98,193,93,70,245,251],23,('x',11),326),([98,97,29,68,245,218],27,('x',2),452),([98,225,61,195,245,207],17,('x',7),395),([98,65,125,65,245,240],30,('x',8),257),([98,193,45,71,245,221],19,('x',13),423),([98,97,77,66,245,229],28,('x',5),354)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmaddwd", ("x", a), b, 4, cc, 6))
                base = [98,225,85,67,245,228]
                bad = []
                for idx, val in [(1,161),(1,241),(1,226),(1,224),(1,233),(1,229),(2,213),(2,81),(2,84),(2,86),(2,87),(3,64),(3,3),(3,35),(3,99),(3,83),(3,75),(4,244),(4,246),(4,64),(5,164),(5,36),(5,100)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 1, 32768]:
                    m = machine(mod, k={3: mask}, zmm={20: pack32(OLD), 21: pack16(A), 4: pack16(B)})
                    m.step(dec(mod, [98,225,85,67,245,228]))
                    self.assertEqual(m.zmm[20], model(A, B, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[20], model(A, B, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={3: mask}, zmm={20: pack32(OLD), 21: pack16(A), 4: pack16(B)})
                    m.step(dec(mod, [98,225,85,195,245,228]))
                    self.assertEqual(m.zmm[20], model(A, B, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: pack16(A2), 15: pack16(B)})
                m.step(dec(mod, [98,65,5,199,245,255])); self.assertEqual(m.zmm[31], model(A2, B, [0]*16, ALL, 1))
                m = machine(mod, k={1: 0x5555}, zmm={30: pack32(OLD), 16: pack16(A), 8: pack16(B)})
                m.step(dec(mod, [98,65,125,65,245,240])); self.assertEqual(m.zmm[30], model(A, B, OLD, 0x5555, 0))
                m = machine(mod, k={5: 0xAAAA}, zmm={25: pack32(OLD), 29: pack16(A2), 9: pack16(B)})
                m.step(dec(mod, [98,65,21,69,245,201])); self.assertEqual(m.zmm[25], model(A2, B, OLD, 0xAAAA, 0))
                m = machine(mod, k={2: ALL}, zmm={18: pack32(OLD), 17: pack16(A), 14: pack16(B)})
                m.step(dec(mod, [98,193,117,194,245,214])); self.assertEqual(m.zmm[18], model(A, B, OLD, ALL, 1))
                m = machine(mod, k={3: ALL}, zmm={21: pack16(A), 4: pack16(B)})
                m.step(dec(mod, [98,225,85,67,245,236])); self.assertEqual(m.zmm[21], model(A, B, [0]*16, ALL, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: ALL}, zmm={20: pack32(OLD), 21: pack16(A), 4: pack16(B)})
            m.step(dec(mod, [98,225,85,67,245,228]))
            lanes = [(m.zmm[20] >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
            self.assertEqual(lanes[0], 11)
            self.assertEqual(lanes[1], (-11) & 0xFFFFFFFF)
            self.assertEqual(lanes[2], 0x80000000)
            self.assertEqual(lanes[3], 2147352578)
            self.assertEqual(lanes, [(A[2*i]*B[2*i] + A[2*i+1]*B[2*i+1]) & 0xFFFFFFFF for i in range(16)])
            m = machine(mod, k={3: 0}, zmm={20: pack32(OLD), 21: pack16(A), 4: pack16(B)})
            m.step(dec(mod, [98,225,85,67,245,228])); self.assertEqual(m.zmm[20], pack32(OLD))
            m = machine(mod, k={3: 0}, zmm={20: pack32(OLD), 21: pack16(A), 4: pack16(B)})
            m.step(dec(mod, [98,225,85,195,245,228])); self.assertEqual(m.zmm[20], 0)
            m = machine(mod, k={3: 1 << 15}, zmm={20: pack32(OLD), 21: pack16(A), 4: pack16(B)})
            m.step(dec(mod, [98,225,85,67,245,228]))
            self.assertEqual(m.zmm[20] & ((1 << 480) - 1), pack32(OLD) & ((1 << 480) - 1))
if __name__ == "__main__": unittest.main()
