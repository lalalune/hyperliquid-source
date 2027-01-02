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
def packf(vals):
    out = 0
    for i, v in enumerate(vals):
        out |= struct.unpack("<I", struct.pack("<f", v))[0] << (32 * i)
    return out
INF = float("inf"); NAN = float("nan")
A = [1.0, 2.0, 3.0, -0.0, 0.0, INF, -INF, NAN, 1.5, -2.0, 100.0, 0.1, -1e30, 5.0, 5.0, -5.0]
B = [2.0, 2.0, 2.0, 0.0, -0.0, INF, 0.0, 1.0, NAN, -1.0, 101.0, 0.2, -1e30, 6.0, 4.0, -4.0]
def model(a, b, mask):
    out = 0
    for i in range(16):
        if mask >> i & 1 and a[i] < b[i]: out |= 1 << i
    return out
ALL = (1 << 16) - 1
class MaskedReg512Src1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,241,84,67,194,212,1],2,('x',4),339),([98,241,124,71,194,192,1],0,('x',0),263),([98,209,4,65,194,255,1],7,('x',15),497),([98,209,92,67,194,217,1],3,('x',9),323),([98,209,116,66,194,200,1],1,('x',8),274),([98,241,12,70,194,239,1],5,('x',7),486),([98,209,60,68,194,244,1],6,('x',12),388),([98,241,100,69,194,227,1],4,('x',3),309),([98,209,84,67,194,212,1],2,('x',12),339)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vcmpltps", ("k", a), b, 16, cc, 7))
                base = [98,241,84,67,194,212,1]
                bad = []
                for idx, val in [(1,177),(1,113),(1,225),(1,242),(1,240),(1,249),(2,212),(2,80),(2,85),(2,86),(3,195),(3,35),(3,99),(3,83),(3,75),(3,64),(4,193),(4,195),(5,148),(5,84),(5,20),(6,0),(6,2),(6,17),(6,31)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, 0x8001, 0x0F0F, 0xF0F0, 1, 1 << 15, 0x1234]:
                    m = machine(mod, k={2: 0xFFFF, 3: mask}, zmm={21: packf(A), 4: packf(B)})
                    m.step(dec(mod, [98,241,84,67,194,212,1]))
                    self.assertEqual(m.k[2], model(A, B, mask), hex(mask))
                m = machine(mod, k={1: ALL}, zmm={31: packf(A), 15: packf(B)})
                m.step(dec(mod, [98,209,4,65,194,255,1])); self.assertEqual(m.k[7], model(A, B, ALL))
                m = machine(mod, k={7: 0x5555}, zmm={16: packf(A), 0: packf(B)})
                m.step(dec(mod, [98,241,124,71,194,192,1])); self.assertEqual(m.k[0], model(A, B, 0x5555))
                # destination equals writemask: mask read before write
                m = machine(mod, k={3: 0xAAAA}, zmm={20: packf(A), 9: packf(B)})
                m.step(dec(mod, [98,209,92,67,194,217,1])); self.assertEqual(m.k[3], model(A, B, 0xAAAA))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: ALL}, zmm={21: packf(A), 4: packf(B)})
            m.step(dec(mod, [98,241,84,67,194,212,1]))
            # LT lanes 0,6,9,10,11,13,15; NaN lanes 7,8 and
            # equality/signed-zero lanes 1,3,4,5,12 are false
            self.assertEqual(m.k[2], sum(1 << i for i in (0, 6, 9, 10, 11, 13, 15)))
            self.assertEqual(m.k[2], model(A, B, ALL))
            m = machine(mod, k={2: 0xFFFF, 3: 0}, zmm={21: packf(A), 4: packf(B)})
            m.step(dec(mod, [98,241,84,67,194,212,1])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={3: ALL}, zmm={21: packf([NAN] * 16), 4: packf(B)})
            m.step(dec(mod, [98,241,84,67,194,212,1])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={3: ALL}, zmm={21: packf(A), 4: packf([NAN] * 16)})
            m.step(dec(mod, [98,241,84,67,194,212,1])); self.assertEqual(m.k[2], 0)
if __name__ == "__main__": unittest.main()
