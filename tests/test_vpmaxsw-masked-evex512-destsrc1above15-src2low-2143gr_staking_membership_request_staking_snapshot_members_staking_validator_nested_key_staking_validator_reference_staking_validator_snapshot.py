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
A = [((i * 12345 + 6789) % 65536) - 32768 for i in range(32)]
A[0] = -32768; A[1] = 32767; A[2] = -1; A[3] = 0
A2 = [((i * 23456 + 1111) % 65536) - 32768 for i in range(32)]
B = [((i * 34567 + 22222) % 65536) - 32768 for i in range(32)]
B[0] = 32767; B[1] = -32768; B[2] = 1; B[3] = -1
OLD = [1000 + i for i in range(32)]
def model(a, b, mask, z, old=OLD):
    return pack16([max(a[i], b[i]) if mask >> i & 1 else (0 if z else old[i]) for i in range(32)])
ALL = (1 << 32) - 1
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,225,85,67,238,228],20,("x",4),339),([98,225,85,195,238,228],20,("x",4),347),([98,225,125,65,238,192],16,("x",0),257),([98,65,5,199,238,255],31,("x",15),511),([98,65,21,69,238,201],25,("x",9),469),([98,193,117,194,238,214],18,("x",14),282),([98,193,29,70,238,251],23,("x",11),454),([98,97,13,68,238,218],27,("x",2),484),([98,225,61,67,238,207],17,("x",7),387),([98,65,125,65,238,240],30,("x",8),257),([98,193,45,71,238,221],19,("x",13),423),([98,97,109,66,238,229],28,("x",5),290)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmaxsw", ("x", a), b, 64, cc, 6))
                base = [98,225,85,67,238,228]
                bad = []
                for idx, val in [(1,241),(1,161),(1,224),(1,226),(1,227),(1,233),(2,213),(2,84),(2,86),(2,87),(2,81),(3,64),(3,3),(3,35),(3,99),(3,83),(3,75),(4,102),(4,63),(4,239),(5,164),(5,36),(5,100)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAAAAAA, 0x55555555, 0x80000001, 0x0F0F0F0F, 0xF0F0F0F0, 1, 1 << 31, 0x89ABCDEF]:
                    m = machine(mod, k={3: mask}, zmm={20: pack16(OLD), 21: pack16(A), 4: pack16(B)})
                    m.step(dec(mod, [98,225,85,67,238,228]))
                    self.assertEqual(m.zmm[20], model(A, B, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[20], model(A, B, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={3: mask}, zmm={20: pack16(OLD), 21: pack16(A), 4: pack16(B)})
                    m.step(dec(mod, [98,225,85,195,238,228]))
                    self.assertEqual(m.zmm[20], model(A, B, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: pack16(A2), 15: pack16(B)})
                m.step(dec(mod, [98,65,5,199,238,255])); self.assertEqual(m.zmm[31], model(A2, B, ALL, 1))
                m = machine(mod, k={1: 0x55555555}, zmm={30: pack16(OLD), 16: pack16(A), 8: pack16(B)})
                m.step(dec(mod, [98,65,125,65,238,240])); self.assertEqual(m.zmm[30], model(A, B, 0x55555555, 0))
                m = machine(mod, k={5: 0xAAAAAAAA}, zmm={25: pack16(OLD), 29: pack16(A2), 9: pack16(B)})
                m.step(dec(mod, [98,65,21,69,238,201])); self.assertEqual(m.zmm[25], model(A2, B, 0xAAAAAAAA, 0))
                m = machine(mod, k={2: ALL}, zmm={18: pack16(OLD), 17: pack16(A), 14: pack16(B)})
                m.step(dec(mod, [98,193,117,194,238,214])); self.assertEqual(m.zmm[18], model(A, B, ALL, 1))
                m = machine(mod, k={3: 0xAAAAAAAA}, zmm={20: pack16(A), 4: pack16(B)})
                m.step(dec(mod, [98,225,93,67,238,228])); self.assertEqual(m.zmm[20], model(A, B, 0xAAAAAAAA, 0, A))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: ALL}, zmm={20: pack16(OLD), 21: pack16(A), 4: pack16(B)})
            m.step(dec(mod, [98,225,85,67,238,228])); self.assertEqual(m.zmm[20], model(A, B, ALL, 0))
            m = machine(mod, k={3: 0}, zmm={20: pack16(OLD), 21: pack16(A), 4: pack16(B)})
            m.step(dec(mod, [98,225,85,67,238,228])); self.assertEqual(m.zmm[20], pack16(OLD))
            m = machine(mod, k={3: 0}, zmm={20: pack16(OLD), 21: pack16(A), 4: pack16(B)})
            m.step(dec(mod, [98,225,85,195,238,228])); self.assertEqual(m.zmm[20], 0)
            m = machine(mod, k={3: 1 << 31}, zmm={20: pack16(OLD), 21: pack16(A), 4: pack16(B)})
            m.step(dec(mod, [98,225,85,67,238,228]))
            self.assertEqual((m.zmm[20] >> 496) & 0xFFFF, max(A[31], B[31]) & 0xFFFF)
            self.assertEqual(m.zmm[20] & ((1 << 496) - 1), pack16(OLD) & ((1 << 496) - 1))
            m = machine(mod, k={3: 1}, zmm={20: pack16(OLD), 21: pack16([-5] + [0] * 31), 4: pack16([-10] + [0] * 31)})
            m.step(dec(mod, [98,225,85,195,238,228]))
            self.assertEqual(m.zmm[20] & 0xFFFF, (-5) & 0xFFFF); self.assertEqual(m.zmm[20] >> 16, 0)
            m = machine(mod, k={3: 1}, zmm={20: pack16(OLD), 21: pack16([-5] + [0] * 31), 4: pack16([3] + [0] * 31)})
            m.step(dec(mod, [98,225,85,67,238,228])); self.assertEqual(m.zmm[20] & 0xFFFF, 3)
if __name__ == "__main__": unittest.main()
