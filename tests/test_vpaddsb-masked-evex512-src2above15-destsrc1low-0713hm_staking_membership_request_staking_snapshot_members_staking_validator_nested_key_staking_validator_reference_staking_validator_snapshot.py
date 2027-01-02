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
A = [305419896, 591751049, 878082202, 1164413355, 1450744508, 1737075661, 2023406814, 2309737967, 2596069120, 2882400273, 3168731426, 3455062579, 3741393732, 4027724885, 19088742, 305419895]
A2 = [4294967295, 0, 2147483648, 2147483647, 2027808452, 387276917, 3041712678, 1401181143, 4055616904, 2415085369, 774553834, 3428989595, 1788458060, 147926525, 2802362286, 1161830751]
B = [4042322160, 4059165169, 4076008178, 4092851187, 4109694196, 4126537205, 4143380214, 4160223223, 4177066232, 4193909241, 4210752250, 4227595259, 4244438268, 4261281277, 4278124286, 4294967295]
OLD = [2779054080, 2779054081, 2779054082, 2779054083, 2779054084, 2779054085, 2779054086, 2779054087, 2779054088, 2779054089, 2779054090, 2779054091, 2779054092, 2779054093, 2779054094, 2779054095]
def model(a, b, old, mask, z):
    pa, pb, po = pack(a), pack(b), pack(old)
    out = 0
    for i in range(64):
        if mask >> i & 1:
            x = (pa >> (8 * i)) & 0xFF; y = (pb >> (8 * i)) & 0xFF
            total = (x - 256 if x & 0x80 else x) + (y - 256 if y & 0x80 else y)
            v = 127 if total > 127 else (-128 if total < -128 else total) & 0xFF
        elif z: v = 0
        else: v = (po >> (8 * i)) & 0xFF
        out |= v << (8 * i)
    return out
ALL = (1 << 64) - 1
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,177,101,74,236,209],2,("x",17),50),([98,177,101,202,236,209],2,("x",17),58),([98,17,125,207,236,255],15,("x",31),15),([98,177,5,73,236,192],0,("x",16),241),([98,49,85,75,236,204],9,("x",20),83),([98,17,13,205,236,197],8,("x",29),237),([98,177,117,78,236,251],7,("x",19),22),([98,177,45,76,236,221],3,("x",21),164),([98,49,77,74,236,230],12,("x",22),98),([98,177,109,73,236,201],1,("x",17),33),([98,145,61,73,236,232],5,("x",24),129),([98,49,69,79,236,208],10,("x",16),119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpaddsb", ("x", a), b, 64, cc, 6))
                base = [98,177,101,74,236,209]
                bad = []
                for idx, val in [(1,241),(1,161),(1,178),(1,176),(1,179),(2,229),(2,97),(2,100),(2,102),(2,103),(3,72),(3,10),(3,26),(3,106),(3,90),(3,66),(4,238),(4,240),(4,0),(5,17),(5,81),(5,145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, (1 << 63) | 1, 0xFF, 0xFF << 56, 0xF0F0F0F0F0F0F0F0]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
                    m.step(dec(mod, [98,177,101,74,236,209]))
                    self.assertEqual(m.zmm[2], model(A, B, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(A, B, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
                    m.step(dec(mod, [98,177,101,202,236,209]))
                    self.assertEqual(m.zmm[2], model(A, B, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack(OLD), 0: pack(A2), 31: pack(B)})
                m.step(dec(mod, [98,17,125,207,236,255])); self.assertEqual(m.zmm[15], model(A2, B, OLD, ALL, 1))
                m = machine(mod, k={1: 0x5555555555555555}, zmm={0: pack(OLD), 15: pack(A), 16: pack(B)})
                m.step(dec(mod, [98,177,5,73,236,192])); self.assertEqual(m.zmm[0], model(A, B, OLD, 0x5555555555555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAAAAAAAAAA}, zmm={9: pack(OLD), 5: pack(A2), 20: pack(B)})
                m.step(dec(mod, [98,49,85,75,236,204])); self.assertEqual(m.zmm[9], model(A2, B, OLD, 0xAAAAAAAAAAAAAAAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack(OLD), 14: pack(A), 29: pack(B)})
                m.step(dec(mod, [98,17,13,205,236,197])); self.assertEqual(m.zmm[8], model(A, B, OLD, ALL, 1))
                m = machine(mod, k={2: ALL}, zmm={3: pack(OLD), 17: pack(B)})
                m.step(dec(mod, [98,177,101,74,236,217])); self.assertEqual(m.zmm[3], model(OLD, B, OLD, ALL, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,101,74,236,209]))
            lanes = [(m.zmm[2] >> (8 * i)) & 0xFF for i in range(64)]
            self.assertEqual(lanes, [104, 70, 36, 2, 128, 88, 54, 20, 140, 106, 72, 38, 158, 128, 90, 56, 176, 142, 108, 74, 194, 160, 128, 92, 212, 178, 144, 110, 230, 196, 162, 128, 248, 215, 180, 146, 10, 233, 198, 164, 28, 251, 217, 182, 46, 13, 235, 200, 64, 31, 253, 219, 82, 49, 15, 237, 100, 67, 33, 255, 118, 85, 51, 17])
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(A2), 17: pack(B)})
            m.step(dec(mod, [98,177,101,74,236,209]))
            lanes = [(m.zmm[2] >> (8 * i)) & 0xFF for i in range(64)]
            self.assertEqual(lanes, [239, 239, 239, 239, 241, 241, 241, 241, 242, 242, 242, 128, 242, 242, 242, 114, 184, 218, 209, 108, 106, 85, 10, 12, 28, 208, 66, 171, 206, 74, 128, 74, 128, 197, 179, 233, 50, 64, 236, 136, 228, 186, 36, 40, 150, 53, 93, 199, 72, 176, 149, 102, 250, 42, 206, 5, 172, 165, 6, 165, 94, 32, 63, 68])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,101,74,236,209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,101,202,236,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 63}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,101,74,236,209]))
            self.assertEqual((m.zmm[2] >> 504) & 0xFF, 17)
            self.assertEqual(m.zmm[2] & ((1 << 504) - 1), pack(OLD) & ((1 << 504) - 1))
if __name__ == "__main__": unittest.main()
