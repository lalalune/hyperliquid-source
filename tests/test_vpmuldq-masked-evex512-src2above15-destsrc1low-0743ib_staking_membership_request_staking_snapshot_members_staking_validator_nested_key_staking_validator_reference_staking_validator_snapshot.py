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
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out
A = [16045690983244890112, 1311768469162688511, 18446744069414584320, 9223372036854775809, 4418424085, 11936128518810867535, 6510615553911095296, 9223372034707292159]
A2 = [1229782937960972290, 2459565878069428224, 3689348816030400511, 4919131756138856447, 6148914689804861440, 7378697632060788679, 8608480565727806016, 9838263507981745600]
B = [14627333967099985920, 841592648308359167, 18369614217785328191, 1393753996069437437, 2623536865310932990, 11068046441648750595, 12297829383904624640, 6148914689804861442]
OLD = [81985529216486895, 18364758544493064720, 1229801703532086340, 6148933456521300104, 11068065209510513868, 15987196962499657728, 1089357896855742840, 9833440827789222417]
def s32(x):
    x &= 0xFFFFFFFF
    return x - (1 << 32) if x >> 31 else x
def model(a, b, old, mask, z):
    out = []
    for i in range(8):
        if mask >> i & 1: out.append((s32(a[i]) * s32(b[i])) & ((1 << 64) - 1))
        elif z: out.append(0)
        else: out.append(old[i])
    return pack(out)
ALL = 0xFF
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 178, 229, 74, 40, 209], 2, ('x', 17), 50), ([98, 178, 229, 202, 40, 209], 2, ('x', 17), 58), ([98, 18, 253, 207, 40, 255], 15, ('x', 31), 15), ([98, 178, 133, 73, 40, 192], 0, ('x', 16), 241), ([98, 50, 213, 75, 40, 204], 9, ('x', 20), 83), ([98, 18, 141, 205, 40, 197], 8, ('x', 29), 237), ([98, 178, 245, 78, 40, 251], 7, ('x', 19), 22), ([98, 178, 173, 76, 40, 221], 3, ('x', 21), 164), ([98, 50, 205, 74, 40, 230], 12, ('x', 22), 98), ([98, 178, 237, 73, 40, 201], 1, ('x', 17), 33), ([98, 146, 189, 73, 40, 232], 5, ('x', 24), 129), ([98, 50, 197, 79, 40, 208], 10, ('x', 16), 119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmuldq", ("x", a), b, 64, cc, 6))
                base = [98,178,229,74,40,209]
                bad = []
                for idx, val in [(1,162),(1,177),(1,179),(1,176),(1,242),(2,101),(2,225),(2,228),(2,230),(2,231),(3,72),(3,10),(3,42),(3,106),(3,90),(3,66),(4,41),(4,39),(4,0),(5,17),(5,81),(5,145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C, 0x01, 0x80]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
                    m.step(dec(mod, [98,178,229,74,40,209]))
                    self.assertEqual(m.zmm[2], model(A, B, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(A, B, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
                    m.step(dec(mod, [98,178,229,202,40,209]))
                    self.assertEqual(m.zmm[2], model(A, B, OLD, mask, 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(A2), 17: pack(B)})
                    m.step(dec(mod, [98,178,229,74,40,209]))
                    self.assertEqual(m.zmm[2], model(A2, B, OLD, mask, 0), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack(OLD), 0: pack(A2), 31: pack(B)})
                m.step(dec(mod, [98,18,253,207,40,255])); self.assertEqual(m.zmm[15], model(A2, B, OLD, ALL, 1))
                m = machine(mod, k={1: 0x55}, zmm={0: pack(OLD), 15: pack(A), 16: pack(B)})
                m.step(dec(mod, [98,178,133,73,40,192])); self.assertEqual(m.zmm[0], model(A, B, OLD, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack(OLD), 5: pack(A2), 20: pack(B)})
                m.step(dec(mod, [98,50,213,75,40,204])); self.assertEqual(m.zmm[9], model(A2, B, OLD, 0xAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack(OLD), 14: pack(A), 29: pack(B)})
                m.step(dec(mod, [98,18,141,205,40,197])); self.assertEqual(m.zmm[8], model(A, B, OLD, ALL, 1))
                m = machine(mod, k={2: ALL}, zmm={3: pack(OLD), 17: pack(B)})
                m.step(dec(mod, [98,178,229,74,40,217])); self.assertEqual(m.zmm[3], model(OLD, B, OLD, ALL, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,178,229,74,40,209]))
            lanes = [(m.zmm[2] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)]
            self.assertEqual(lanes, [4611686018427387904, 1, 0, 18446744073709551613, 18446744073462638038, 18446744070746588653, 18446744069414584320, 4294967294])
            self.assertEqual(lanes[0], 1 << 62)
            self.assertEqual(lanes[1], 1)
            self.assertEqual(lanes[2], 0)
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(A2), 17: pack(B)})
            m.step(dec(mod, [98,178,229,74,40,209]))
            lanes = [(m.zmm[2] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)]
            self.assertEqual(lanes, [18446744069414584320, 2147483648, 2147481499516353, 3, 0, 18446744073709514581, 18446744008173551616, 18446744073707551616])
            self.assertEqual(lanes[3], 3)
            hi_a = [v | 0xFFFFFFFF00000000 for v in A]
            hi_b = [v & 0xFFFFFFFF for v in B]
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(hi_a), 17: pack(hi_b)})
            m.step(dec(mod, [98,178,229,74,40,209]))
            self.assertEqual(m.zmm[2], model(A, B, OLD, ALL, 0))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,178,229,74,40,209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,178,229,202,40,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 7}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,178,229,74,40,209]))
            self.assertEqual((m.zmm[2] >> 448) & ((1 << 64) - 1), 4294967294)
            self.assertEqual(m.zmm[2] & ((1 << 448) - 1), pack(OLD) & ((1 << 448) - 1))
if __name__ == "__main__": unittest.main()
