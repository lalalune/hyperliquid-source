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
    out = []
    for i in range(16):
        if mask >> i & 1: out.append(min(a[i] - (1 << 32) if a[i] >> 31 else a[i], b[i] - (1 << 32) if b[i] >> 31 else b[i]) & 0xFFFFFFFF)
        elif z: out.append(0)
        else: out.append(old[i])
    return pack(out)
ALL = (1 << 16) - 1
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,178,101,74,57,209],2,("x",17),50),([98,178,101,202,57,209],2,("x",17),58),([98,18,125,207,57,255],15,("x",31),15),([98,178,5,73,57,192],0,("x",16),241),([98,50,85,75,57,204],9,("x",20),83),([98,18,13,205,57,197],8,("x",29),237),([98,178,117,78,57,251],7,("x",19),22),([98,178,45,76,57,221],3,("x",21),164),([98,50,77,74,57,230],12,("x",22),98),([98,178,109,73,57,201],1,("x",17),33),([98,146,61,73,57,232],5,("x",24),129),([98,50,69,79,57,208],10,("x",16),119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpminsd", ("x", a), b, 64, cc, 6))
                base = [98,178,101,74,57,209]
                bad = []
                for idx, val in [(1,241),(1,161),(1,177),(1,176),(1,179),(2,229),(2,97),(2,100),(2,102),(2,103),(3,72),(3,10),(3,26),(3,106),(3,90),(3,66),(4,238),(4,240),(4,0),(5,17),(5,81),(5,145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0xF0F0]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
                    m.step(dec(mod, [98,178,101,74,57,209]))
                    self.assertEqual(m.zmm[2], model(A, B, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(A, B, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
                    m.step(dec(mod, [98,178,101,202,57,209]))
                    self.assertEqual(m.zmm[2], model(A, B, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack(OLD), 0: pack(A2), 31: pack(B)})
                m.step(dec(mod, [98,18,125,207,57,255])); self.assertEqual(m.zmm[15], model(A2, B, OLD, ALL, 1))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack(OLD), 15: pack(A), 16: pack(B)})
                m.step(dec(mod, [98,178,5,73,57,192])); self.assertEqual(m.zmm[0], model(A, B, OLD, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack(OLD), 5: pack(A2), 20: pack(B)})
                m.step(dec(mod, [98,50,85,75,57,204])); self.assertEqual(m.zmm[9], model(A2, B, OLD, 0xAAAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack(OLD), 14: pack(A), 29: pack(B)})
                m.step(dec(mod, [98,18,13,205,57,197])); self.assertEqual(m.zmm[8], model(A, B, OLD, ALL, 1))
                m = machine(mod, k={2: ALL}, zmm={3: pack(OLD), 17: pack(B)})
                m.step(dec(mod, [98,178,101,74,57,217])); self.assertEqual(m.zmm[3], model(OLD, B, OLD, ALL, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,178,101,74,57,209]))
            lanes = [(m.zmm[2] >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
            self.assertEqual(lanes, [4042322160, 4059165169, 4076008178, 4092851187, 4109694196, 4126537205, 4143380214, 2309737967, 2596069120, 2882400273, 3168731426, 3455062579, 3741393732, 4027724885, 4278124286, 4294967295])
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(A2), 17: pack(B)})
            m.step(dec(mod, [98,178,101,74,57,209]))
            lanes = [(m.zmm[2] >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
            self.assertEqual(lanes, [4042322160, 4059165169, 2147483648, 4092851187, 4109694196, 4126537205, 3041712678, 4160223223, 4055616904, 2415085369, 4210752250, 3428989595, 4244438268, 4261281277, 2802362286, 4294967295])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,178,101,74,57,209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,178,101,202,57,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 15}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,178,101,74,57,209]))
            self.assertEqual((m.zmm[2] >> 480) & 0xFFFFFFFF, 4294967295)
            self.assertEqual(m.zmm[2] & ((1 << 480) - 1), pack(OLD) & ((1 << 480) - 1))
if __name__ == "__main__": unittest.main()
