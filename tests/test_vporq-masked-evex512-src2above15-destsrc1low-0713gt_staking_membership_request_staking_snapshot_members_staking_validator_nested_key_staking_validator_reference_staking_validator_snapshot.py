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
def packq(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out
def qwords(vals):
    return [vals[2 * i] | vals[2 * i + 1] << 32 for i in range(8)]
def model(a, b, old, mask, z):
    aq, bq, oq = qwords(a), qwords(b), qwords(old)
    out = []
    for i in range(8):
        if mask >> i & 1: out.append(aq[i] | bq[i])
        elif z: out.append(0)
        else: out.append(oq[i])
    return packq(out)
ALL = (1 << 8) - 1
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,177,229,74,235,209],2,("x",17),50),([98,177,229,202,235,209],2,("x",17),58),([98,17,253,207,235,255],15,("x",31),15),([98,177,133,73,235,192],0,("x",16),241),([98,49,213,75,235,204],9,("x",20),83),([98,17,141,205,235,197],8,("x",29),237),([98,177,245,78,235,251],7,("x",19),22),([98,177,173,76,235,221],3,("x",21),164),([98,49,205,74,235,230],12,("x",22),98),([98,177,237,73,235,201],1,("x",17),33),([98,145,189,73,235,232],5,("x",24),129),([98,49,197,79,235,208],10,("x",16),119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vporq", ("x", a), b, 64, cc, 6))
                base = [98,177,229,74,235,209]
                bad = []
                for idx, val in [(1,241),(1,161),(1,178),(1,176),(1,179),(2,101),(2,225),(2,228),(2,230),(2,231),(3,72),(3,10),(3,26),(3,106),(3,90),(3,66),(4,234),(4,236),(4,239),(5,17),(5,81),(5,145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0xCC]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
                    m.step(dec(mod, [98,177,229,74,235,209]))
                    self.assertEqual(m.zmm[2], model(A, B, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(A, B, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
                    m.step(dec(mod, [98,177,229,202,235,209]))
                    self.assertEqual(m.zmm[2], model(A, B, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack(OLD), 0: pack(A2), 31: pack(B)})
                m.step(dec(mod, [98,17,253,207,235,255])); self.assertEqual(m.zmm[15], model(A2, B, OLD, ALL, 1))
                m = machine(mod, k={1: 0x55}, zmm={0: pack(OLD), 15: pack(A), 16: pack(B)})
                m.step(dec(mod, [98,177,133,73,235,192])); self.assertEqual(m.zmm[0], model(A, B, OLD, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack(OLD), 5: pack(A2), 20: pack(B)})
                m.step(dec(mod, [98,49,213,75,235,204])); self.assertEqual(m.zmm[9], model(A2, B, OLD, 0xAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack(OLD), 14: pack(A), 29: pack(B)})
                m.step(dec(mod, [98,17,141,205,235,197])); self.assertEqual(m.zmm[8], model(A, B, OLD, ALL, 1))
                m = machine(mod, k={2: ALL}, zmm={3: pack(OLD), 17: pack(B)})
                m.step(dec(mod, [98,177,229,74,235,217])); self.assertEqual(m.zmm[3], model(OLD, B, OLD, ALL, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,229,74,235,209]))
            lanes = [(m.zmm[2] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)]
            self.assertEqual(lanes, [17579229373405656824, 17868027106214476538, 17869720362711580412, 18446744073692708606, 18157944124680765432, 18445613758559550458, 18302626678020374524, 18446744073709551614])
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(A2), 17: pack(B)})
            m.step(dec(mod, [98,177,229,74,235,209]))
            lanes = [(m.zmm[2] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)]
            self.assertEqual(lanes, [17433981654212280319, 18446744073490592498, 17867457533522605812, 17868022691005398774, 18445618147931979256, 18445613758559222522, 18302063728050175228, 18446744073709486078])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,229,74,235,209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,229,202,235,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 7}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,229,74,235,209]))
            self.assertEqual((m.zmm[2] >> 448) & ((1 << 64) - 1), 18446744073709551614)
            self.assertEqual(m.zmm[2] & ((1 << 448) - 1), pack(OLD) & ((1 << 448) - 1))
if __name__ == "__main__": unittest.main()
