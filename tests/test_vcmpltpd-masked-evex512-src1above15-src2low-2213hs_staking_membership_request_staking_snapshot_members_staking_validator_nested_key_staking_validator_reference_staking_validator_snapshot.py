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
def packd(vals):
    out = 0
    for i, v in enumerate(vals): out |= struct.unpack("<Q", struct.pack("<d", v))[0] << (64 * i)
    return out
A = [1.5, 2.25, 0.0, -0.0, float("inf"), float("-inf"), float("nan"), 3.0]
B = [2.0, 2.25, -0.0, 0.0, float("inf"), 0.0, 1.0, float("nan")]
def model(a, b, mask):
    return sum((1 << i) for i in range(8) if (mask >> i & 1) and a[i] < b[i])
ALL = (1 << 8) - 1
class MaskedReg512Src1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, kd, b, cc in [([98,241,213,69,194,220,1],3,("x",4),341),([98,241,253,65,194,192,1],0,("x",0),257),([98,209,133,71,194,255,1],7,("x",15),503),([98,209,245,67,194,208,1],2,("x",8),275),([98,209,149,66,194,233,1],5,("x",9),466),([98,209,237,70,194,206,1],1,("x",14),294),([98,209,197,68,194,243,1],6,("x",11),372),([98,241,165,71,194,226,1],4,("x",2),439),([98,241,221,67,194,223,1],3,("x",7),323),([98,209,141,71,194,199,1],0,("x",15),487)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vcmpltpd", ("k", kd), b, 8, cc, 7))
                base = [98,241,213,69,194,220,1]
                bad = []
                for idx, val in [(1,113),(1,177),(1,225),(1,240),(1,242),(1,243),(2,85),(2,209),(2,212),(2,214),(2,215),(3,197),(3,5),(3,37),(3,101),(3,85),(3,77),(3,64),(4,193),(4,195),(5,156),(5,92),(5,28),(6,0),(6,2),(6,17)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 1, 1 << 7, 0x3C]:
                    m = machine(mod, k={5: mask, 3: 0xFF}, zmm={21: packd(A), 4: packd(B)})
                    m.step(dec(mod, [98,241,213,69,194,220,1]))
                    self.assertEqual(m.k[3], model(A, B, mask), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: packd(A), 15: packd(B)})
                m.step(dec(mod, [98,209,133,71,194,255,1])); self.assertEqual(m.k[7], model(A, B, ALL))
                m = machine(mod, k={1: 0x55}, zmm={16: packd(B), 0: packd(A)})
                m.step(dec(mod, [98,241,253,65,194,192,1])); self.assertEqual(m.k[0], model(B, A, 0x55))
                m = machine(mod, k={3: 0xAA}, zmm={20: packd(A), 7: packd(B)})
                m.step(dec(mod, [98,241,221,67,194,223,1])); self.assertEqual(m.k[3], model(A, B, 0xAA))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={5: ALL, 3: 0xFF}, zmm={21: packd(A), 4: packd(B)})
            m.step(dec(mod, [98,241,213,69,194,220,1]))
            self.assertEqual(m.k[3], 0b00100001)
            m = machine(mod, k={5: 0, 3: 0xFF}, zmm={21: packd(A), 4: packd(B)})
            m.step(dec(mod, [98,241,213,69,194,220,1])); self.assertEqual(m.k[3], 0)
            m = machine(mod, k={5: ALL}, zmm={21: packd(B), 4: packd(A)})
            m.step(dec(mod, [98,241,213,69,194,220,1])); self.assertEqual(m.k[3], model(B, A, ALL))
if __name__ == "__main__": unittest.main()
