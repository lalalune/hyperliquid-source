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
A = [-32768, 32767, -32768, 1, -1, 16384, 16384, 0, 12345, -22222, 30000, -30000, 8192, -8192, 1000, -1000, 32767, -32768, 2, -2, 16383, -16383, 21845, -21846, 1, -1, 32767, 123, -456, 7890, -9876, 5555]
A2 = [32767, -32768, 1, -32768, 16384, -1, 0, 16384, -30000, 30000, -22222, 12345, -8192, 8192, -1000, 1000, -32768, 32767, -2, 2, -16383, 16383, -21846, 21845, -1, 1, 123, 32767, 7890, -456, -9876, -5555]
B = [-32768, 32767, 32767, 16384, 16384, 16384, -16384, 32767, -16384, 16384, 10922, -10922, 32767, 32767, -32768, 32767, 1, 1, 16384, 16384, 2, 2, 3, 3, 16383, 16383, 32767, -32768, 10000, 10000, -10000, 20000]
OLD = [4096, 4369, 4642, 4915, 5188, 5461, 5734, 6007, 6280, 6553, 6826, 7099, 7372, 7645, 7918, 8191, 8464, 8737, 9010, 9283, 9556, 9829, 10102, 10375, 10648, 10921, 11194, 11467, 11740, 12013, 12286, 12559]
def sgn(x): return x - 65536 if x > 32767 else x
def model(a, b, old, mask, z):
    out = []
    for i in range(32):
        if mask >> i & 1: out.append((((sgn(a[i]) * sgn(b[i]) >> 14) + 1) >> 1) & 0xFFFF)
        elif z: out.append(0)
        else: out.append(old[i])
    return pack(out)
ALL = (1 << 32) - 1
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 178, 101, 74, 11, 209], 2, ('x', 17), 50), ([98, 178, 101, 202, 11, 209], 2, ('x', 17), 58), ([98, 18, 125, 207, 11, 255], 15, ('x', 31), 15), ([98, 178, 5, 73, 11, 192], 0, ('x', 16), 241), ([98, 50, 85, 75, 11, 204], 9, ('x', 20), 83), ([98, 18, 13, 205, 11, 197], 8, ('x', 29), 237), ([98, 178, 117, 78, 11, 251], 7, ('x', 19), 22), ([98, 178, 45, 76, 11, 221], 3, ('x', 21), 164), ([98, 50, 77, 74, 11, 230], 12, ('x', 22), 98), ([98, 178, 109, 73, 11, 201], 1, ('x', 17), 33), ([98, 146, 61, 73, 11, 232], 5, ('x', 24), 129), ([98, 50, 69, 79, 11, 208], 10, ('x', 16), 119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmulhrsw", ("x", a), b, 64, cc, 6))
                base = [98,178,101,74,11,209]
                bad = []
                for idx, val in [(1,162),(1,177),(1,179),(1,176),(1,242),(2,229),(2,97),(2,100),(2,102),(2,103),(3,72),(3,10),(3,42),(3,106),(3,90),(3,66),(4,12),(4,10),(4,0),(5,17),(5,81),(5,145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAAAAAA, 0x55555555, (1 << 31) | 1, 0xFF, 0xFF << 24, 0xFF00FF00]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
                    m.step(dec(mod, [98,178,101,74,11,209]))
                    self.assertEqual(m.zmm[2], model(A, B, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(A, B, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
                    m.step(dec(mod, [98,178,101,202,11,209]))
                    self.assertEqual(m.zmm[2], model(A, B, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack(OLD), 0: pack(A2), 31: pack(B)})
                m.step(dec(mod, [98,18,125,207,11,255])); self.assertEqual(m.zmm[15], model(A2, B, OLD, ALL, 1))
                m = machine(mod, k={1: 0x55555555}, zmm={0: pack(OLD), 15: pack(A), 16: pack(B)})
                m.step(dec(mod, [98,178,5,73,11,192])); self.assertEqual(m.zmm[0], model(A, B, OLD, 0x55555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAA}, zmm={9: pack(OLD), 5: pack(A2), 20: pack(B)})
                m.step(dec(mod, [98,50,85,75,11,204])); self.assertEqual(m.zmm[9], model(A2, B, OLD, 0xAAAAAAAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack(OLD), 14: pack(A), 29: pack(B)})
                m.step(dec(mod, [98,18,13,205,11,197])); self.assertEqual(m.zmm[8], model(A, B, OLD, ALL, 1))
                m = machine(mod, k={2: ALL}, zmm={3: pack(OLD), 17: pack(B)})
                m.step(dec(mod, [98,178,101,74,11,217])); self.assertEqual(m.zmm[3], model(OLD, B, OLD, ALL, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,178,101,74,11,209]))
            lanes = [(m.zmm[2] >> (16 * i)) & 0xFFFF for i in range(32)]
            self.assertEqual(lanes, [32768, 32766, 32769, 1, 0, 8192, 57344, 0, 59364, 54425, 9999, 9999, 8192, 57344, 64536, 64536, 1, 65535, 1, 65535, 1, 65535, 2, 65534, 0, 0, 32766, 65413, 65397, 2408, 3014, 3391])
            self.assertEqual(lanes[:8], [32768, 32766, 32769, 1, 0, 8192, 57344, 0])  # -32768*-32768 wraps to 0x8000, no saturation
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(A2), 17: pack(B)})
            m.step(dec(mod, [98,178,101,74,11,209]))
            lanes = [(m.zmm[2] >> (16 * i)) & 0xFFFF for i in range(32)]
            self.assertEqual(lanes, [32769, 32769, 1, 49152, 8192, 0, 0, 16384, 15000, 15000, 58129, 61421, 57344, 8192, 1000, 1000, 65535, 1, 65535, 1, 65535, 1, 65534, 2, 0, 0, 123, 32769, 2408, 65397, 3014, 62145])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,178,101,74,11,209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,178,101,202,11,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 31}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,178,101,74,11,209]))
            self.assertEqual((m.zmm[2] >> 496) & 0xFFFF, 3391)
            self.assertEqual(m.zmm[2] & ((1 << 496) - 1), pack(OLD) & ((1 << 496) - 1))
if __name__ == "__main__": unittest.main()
