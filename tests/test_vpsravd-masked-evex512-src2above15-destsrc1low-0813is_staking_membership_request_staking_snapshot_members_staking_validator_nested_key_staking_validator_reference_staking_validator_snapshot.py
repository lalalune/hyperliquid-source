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
A = [0x80000000, 0x7FFFFFFF, 0xFFFF0000, 0x40000000, 0x80000001, 0x00000001, 0xF0000000, 0x12345678, 0xDEADBEEF, 0x00008000, 0xFFFF8000, 0x55555555, 0xAAAAAAAA, 0x00000000, 0xFFFFFFFF, 0x01020304]
A2 = list(reversed(A))
B = [0, 1, 31, 32, 33, 0xFFFFFFFF, 4, 8, 16, 15, 31, 2, 1, 100, 0, 7]
OLD = [0xA0000000 + i for i in range(16)]
def model(a, b, old, mask, z):
    out = []
    for i in range(16):
        if mask >> i & 1:
            v, c = a[i], b[i]
            if c >= 32:
                out.append(0xFFFFFFFF if v >> 31 else 0)
            else:
                s = v - (1 << 32) if v >> 31 else v
                out.append((s >> c) & 0xFFFFFFFF)
        elif z: out.append(0)
        else: out.append(old[i])
    return pack(out)
ALL = (1 << 16) - 1
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,178,101,74,70,209],2,("x",17),50),([98,178,101,202,70,209],2,("x",17),58),([98,18,125,207,70,255],15,("x",31),15),([98,178,5,73,70,192],0,("x",16),241),([98,50,85,75,70,204],9,("x",20),83),([98,18,13,205,70,197],8,("x",29),237),([98,178,117,78,70,251],7,("x",19),22),([98,178,45,76,70,221],3,("x",21),164),([98,50,77,74,70,230],12,("x",22),98),([98,178,109,73,70,201],1,("x",17),33),([98,146,61,73,70,232],5,("x",24),129),([98,50,69,79,70,208],10,("x",16),119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpsravd", ("x", a), b, 16, cc, 6))
                base = [98,178,101,74,70,209]
                bad = []
                for idx, val in [(1,162),(1,242),(1,177),(1,179),(1,176),(1,186),(1,182),(2,229),(2,97),(2,100),(2,102),(2,103),(3,10),(3,42),(3,106),(3,90),(3,66),(3,72),(4,69),(4,71),(4,0),(5,17),(5,81),(5,145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x0F0F]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
                    m.step(dec(mod, [98,178,101,74,70,209]))
                    self.assertEqual(m.zmm[2], model(A, B, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(A, B, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
                    m.step(dec(mod, [98,178,101,202,70,209]))
                    self.assertEqual(m.zmm[2], model(A, B, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack(OLD), 0: pack(A2), 31: pack(B)})
                m.step(dec(mod, [98,18,125,207,70,255])); self.assertEqual(m.zmm[15], model(A2, B, OLD, ALL, 1))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack(OLD), 15: pack(A), 16: pack(B)})
                m.step(dec(mod, [98,178,5,73,70,192])); self.assertEqual(m.zmm[0], model(A, B, OLD, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack(OLD), 5: pack(A2), 20: pack(B)})
                m.step(dec(mod, [98,50,85,75,70,204])); self.assertEqual(m.zmm[9], model(A2, B, OLD, 0xAAAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack(OLD), 14: pack(A), 29: pack(B)})
                m.step(dec(mod, [98,18,13,205,70,197])); self.assertEqual(m.zmm[8], model(A, B, OLD, ALL, 1))
                # destination aliases first source (read before write), merging and full
                m = machine(mod, k={2: 0x5555}, zmm={3: pack(A), 17: pack(B)})
                m.step(dec(mod, [98,178,101,74,70,217])); self.assertEqual(m.zmm[3], model(A, B, A, 0x5555, 0))
                m = machine(mod, k={2: ALL}, zmm={3: pack(A), 17: pack(B)})
                m.step(dec(mod, [98,178,101,74,70,217])); self.assertEqual(m.zmm[3], model(A, B, A, ALL, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,178,101,74,70,209]))
            lanes = [(m.zmm[2] >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
            self.assertEqual(lanes, [0x80000000, 0x3FFFFFFF, 0xFFFFFFFF, 0, 0xFFFFFFFF, 0, 0xFF000000, 0x00123456, 0xFFFFDEAD, 1, 0xFFFFFFFF, 0x15555555, 0xD5555555, 0, 0xFFFFFFFF, 0x00020406])
            # shift 0 keeps lane, shift 1, shift 31, count 32 and huge sign-fill
            self.assertEqual(lanes[0], 0x80000000)
            self.assertEqual(lanes[1], 0x3FFFFFFF)
            self.assertEqual(lanes[2], 0xFFFFFFFF)
            self.assertEqual(lanes[3], 0)
            self.assertEqual(lanes[4], 0xFFFFFFFF)
            self.assertEqual(lanes[5], 0)
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(A2), 17: pack(B)})
            m.step(dec(mod, [98,178,101,74,70,209]))
            lanes = [(m.zmm[2] >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
            self.assertEqual(lanes, [0x01020304, 0xFFFFFFFF, 0, 0xFFFFFFFF, 0, 0xFFFFFFFF, 0x800, 0xFFDEADBE, 0x1234, 0xFFFFE000, 0, 0xE0000000, 0x20000000, 0xFFFFFFFF, 0x7FFFFFFF, 0xFF000000])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,178,101,74,70,209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,178,101,202,70,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 15}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,178,101,74,70,209]))
            self.assertEqual((m.zmm[2] >> 480) & 0xFFFFFFFF, 0x00020406)
            self.assertEqual(m.zmm[2] & ((1 << 480) - 1), pack(OLD) & ((1 << 480) - 1))
if __name__ == "__main__": unittest.main()
