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
A = [0x00000001, 0x80000001, 0xFFFFFFFF, 0x12345678, 0x00000003, 0x7FFFFFFF, 0x00010000, 0xDEADBEEF, 0x00000000, 0x55555555, 0xAAAAAAAA, 0x000000FF, 0x01020304, 0x80000000, 0x0000FFFF, 0x0F0F0F0F]
A2 = [0xFFFFFFFF, 0x00000002, 0x40000000, 0x00000001, 0x12345678, 0x00000000, 0x80000000, 0x00000007, 0x11111111, 0x22222222, 0x33333333, 0x44444444, 0x55555555, 0x66666666, 0x77777777, 0x88888888]
B = [0, 1, 31, 32, 33, 2, 16, 0xFFFFFFFF, 8, 3, 1, 24, 4, 0, 17, 100]
OLD = [0xA5000000 + i for i in range(16)]
def model(a, b, old, mask, z):
    out = []
    for i in range(16):
        if mask >> i & 1: out.append(0 if b[i] > 31 else (a[i] << b[i]) & 0xFFFFFFFF)
        elif z: out.append(0)
        else: out.append(old[i])
    return pack(out)
ALL = (1 << 16) - 1
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 178, 101, 74, 71, 209], 2, ('x', 17), 50), ([98, 178, 101, 202, 71, 209], 2, ('x', 17), 58), ([98, 18, 125, 207, 71, 255], 15, ('x', 31), 15), ([98, 178, 5, 73, 71, 192], 0, ('x', 16), 241), ([98, 50, 85, 75, 71, 204], 9, ('x', 20), 83), ([98, 18, 13, 205, 71, 197], 8, ('x', 29), 237), ([98, 178, 117, 78, 71, 251], 7, ('x', 19), 22), ([98, 178, 45, 76, 71, 221], 3, ('x', 21), 164), ([98, 50, 77, 74, 71, 230], 12, ('x', 22), 98), ([98, 178, 109, 73, 71, 201], 1, ('x', 17), 33), ([98, 146, 61, 73, 71, 232], 5, ('x', 24), 129), ([98, 50, 69, 79, 71, 208], 10, ('x', 16), 119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpsllvd", ("x", a), b, 16, cc, 6))
                base = [98,178,101,74,71,209]
                bad = []
                for idx, val in [(1,242),(1,162),(1,177),(1,179),(1,186),(1,182),(1,176),(2,229),(2,97),(2,100),(2,102),(2,103),(3,10),(3,42),(3,106),(3,90),(3,66),(3,72),(4,0),(4,255),(5,17),(5,81),(5,145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, (1 << 15) | 1, 0xFF, 0xFF00, 0xF0F0]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
                    m.step(dec(mod, [98,178,101,74,71,209]))
                    self.assertEqual(m.zmm[2], model(A, B, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(A, B, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
                    m.step(dec(mod, [98,178,101,202,71,209]))
                    self.assertEqual(m.zmm[2], model(A, B, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack(OLD), 0: pack(A2), 31: pack(B)})
                m.step(dec(mod, [98,18,125,207,71,255])); self.assertEqual(m.zmm[15], model(A2, B, OLD, ALL, 1))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack(OLD), 15: pack(A), 16: pack(B)})
                m.step(dec(mod, [98,178,5,73,71,192])); self.assertEqual(m.zmm[0], model(A, B, OLD, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack(OLD), 5: pack(A2), 20: pack(B)})
                m.step(dec(mod, [98,50,85,75,71,204])); self.assertEqual(m.zmm[9], model(A2, B, OLD, 0xAAAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack(OLD), 14: pack(A), 29: pack(B)})
                m.step(dec(mod, [98,18,13,205,71,197])); self.assertEqual(m.zmm[8], model(A, B, OLD, ALL, 1))
                m = machine(mod, k={2: ALL}, zmm={3: pack(A), 17: pack(B)})
                m.step(dec(mod, [98,178,101,74,71,217])); self.assertEqual(m.zmm[3], model(A, B, A, ALL, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,178,101,74,71,209]))
            lanes = [(m.zmm[2] >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
            self.assertEqual(lanes, [0x00000001, 0x00000002, 0x80000000, 0, 0, 0xFFFFFFFC, 0, 0, 0, 0xAAAAAAA8, 0x55555554, 0xFF000000, 0x10203040, 0x80000000, 0xFFFE0000, 0])
            # shift 0 identity, shift 1, shift 31; counts 32, 33, 100 and 0xFFFFFFFF give 0 (whole count, not low 5 bits)
            self.assertEqual(lanes[0], A[0]); self.assertEqual(lanes[3], 0); self.assertEqual(lanes[4], 0); self.assertEqual(lanes[7], 0); self.assertEqual(lanes[15], 0)
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(A2), 17: pack(B)})
            m.step(dec(mod, [98,178,101,74,71,209]))
            lanes = [(m.zmm[2] >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
            self.assertEqual(lanes, [0xFFFFFFFF, 0x00000004, 0, 0, 0, 0, 0, 0, 0x11111100, 0x11111110, 0x66666666, 0x44000000, 0x55555550, 0x66666666, 0xEEEE0000, 0])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,178,101,74,71,209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,178,101,202,71,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 15}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,178,101,74,71,209]))
            self.assertEqual((m.zmm[2] >> 480) & 0xFFFFFFFF, 0)
            self.assertEqual(m.zmm[2] & ((1 << 480) - 1), pack(OLD) & ((1 << 480) - 1))
if __name__ == "__main__": unittest.main()
