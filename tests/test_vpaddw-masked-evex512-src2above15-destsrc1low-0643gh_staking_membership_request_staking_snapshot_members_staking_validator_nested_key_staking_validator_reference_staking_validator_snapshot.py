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
A = [60000, 64099, 2662, 6761, 10860, 14959, 19058, 23157, 27256, 31355, 35454, 39553, 43652, 47751, 51850, 55949, 60048, 64147, 2710, 6809, 10908, 15007, 19106, 23205, 27304, 31403, 35502, 39601, 43700, 47799, 51898, 55997]
B = [5000, 13191, 21382, 29573, 37764, 45955, 54146, 62337, 4992, 13183, 21374, 29565, 37756, 45947, 54138, 62329, 4984, 13175, 21366, 29557, 37748, 45939, 54130, 62321, 4976, 13167, 21358, 29549, 37740, 45931, 54122, 62313]
A2 = [65535, 32768, 1, 0, 40000, 65535, 32768, 1, 0, 40000, 65535, 32768, 1, 0, 40000, 65535, 32768, 1, 0, 40000, 65535, 32768, 1, 0, 40000, 65535, 32768, 1, 0, 40000, 65535, 2]
B2 = [1, 32768, 65535, 0, 30000, 1, 32768, 65535, 0, 30000, 1, 32768, 65535, 0, 30000, 1, 32768, 65535, 0, 30000, 1, 32768, 65535, 0, 30000, 1, 32768, 65535, 0, 30000, 2, 65534]
OLD = [49152, 49409, 49666, 49923, 50180, 50437, 50694, 50951, 51208, 51465, 51722, 51979, 52236, 52493, 52750, 53007, 53264, 53521, 53778, 54035, 54292, 54549, 54806, 55063, 55320, 55577, 55834, 56091, 56348, 56605, 56862, 57119]
def model(a, b, old, mask, z):
    return pack([((a[i] + b[i]) & 0xFFFF) if mask >> i & 1 else (0 if z else old[i]) for i in range(32)])
ALL = (1 << 32) - 1
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,177,101,74,253,209],2,("x",17),50),([98,177,101,202,253,209],2,("x",17),58),([98,17,125,207,253,255],15,("x",31),15),([98,177,5,73,253,192],0,("x",16),241),([98,49,85,75,253,204],9,("x",20),83),([98,17,13,205,253,197],8,("x",29),237),([98,177,117,78,253,251],7,("x",19),22),([98,177,45,76,253,221],3,("x",21),164),([98,49,77,74,253,230],12,("x",22),98),([98,177,109,73,253,201],1,("x",17),33),([98,145,61,73,253,232],5,("x",24),129),([98,49,69,79,253,208],10,("x",16),119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpaddw", ("x", a), b, 32, cc, 6))
                base = [98,177,101,74,253,209]
                bad = []
                for idx, val in [(1,241),(1,161),(1,178),(1,179),(1,176),(2,229),(2,97),(2,100),(2,102),(2,103),(3,10),(3,42),(3,90),(3,66),(3,72),(4,0),(4,255),(4,252),(4,254),(5,17),(5,81),(5,145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAAAAAA, 0x55555555, 0x80000001, 0x0000FFFF, 0xFFFF0000, 0xF0F0F0F0]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
                    m.step(dec(mod, [98,177,101,74,253,209]))
                    self.assertEqual(m.zmm[2], model(A, B, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(A, B, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
                    m.step(dec(mod, [98,177,101,202,253,209]))
                    self.assertEqual(m.zmm[2], model(A, B, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack(OLD), 0: pack(A2), 31: pack(B2)})
                m.step(dec(mod, [98,17,125,207,253,255])); self.assertEqual(m.zmm[15], model(A2, B2, OLD, ALL, 1))
                m = machine(mod, k={1: 0x55555555}, zmm={0: pack(OLD), 15: pack(A), 16: pack(B)})
                m.step(dec(mod, [98,177,5,73,253,192])); self.assertEqual(m.zmm[0], model(A, B, OLD, 0x55555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAA}, zmm={9: pack(OLD), 5: pack(A2), 20: pack(B2)})
                m.step(dec(mod, [98,49,85,75,253,204])); self.assertEqual(m.zmm[9], model(A2, B2, OLD, 0xAAAAAAAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack(OLD), 14: pack(A), 29: pack(B)})
                m.step(dec(mod, [98,17,13,205,253,197])); self.assertEqual(m.zmm[8], model(A, B, OLD, ALL, 1))
                m = machine(mod, k={2: ALL}, zmm={3: pack(OLD), 17: pack(B)})
                m.step(dec(mod, [98,177,101,74,253,217])); self.assertEqual(m.zmm[3], model(OLD, B, OLD, ALL, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,101,74,253,209]))
            self.assertEqual([(m.zmm[2] >> (16 * i)) & 0xFFFF for i in range(32)], [65000, 11754, 24044, 36334, 48624, 60914, 7668, 19958, 32248, 44538, 56828, 3582, 15872, 28162, 40452, 52742, 65032, 11786, 24076, 36366, 48656, 60946, 7700, 19990, 32280, 44570, 56860, 3614, 15904, 28194, 40484, 52774])
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(A2), 17: pack(B2)})
            m.step(dec(mod, [98,177,101,74,253,209]))
            self.assertEqual([(m.zmm[2] >> (16 * i)) & 0xFFFF for i in range(32)], [0, 0, 0, 0, 4464, 0, 0, 0, 0, 4464, 0, 0, 0, 0, 4464, 0, 0, 0, 0, 4464, 0, 0, 0, 0, 4464, 0, 0, 0, 0, 4464, 1, 0])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,101,74,253,209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,101,202,253,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 31}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,101,74,253,209]))
            self.assertEqual((m.zmm[2] >> 496) & 0xFFFF, 52774)
            self.assertEqual(m.zmm[2] & ((1 << 496) - 1), pack(OLD) & ((1 << 496) - 1))
if __name__ == "__main__": unittest.main()
