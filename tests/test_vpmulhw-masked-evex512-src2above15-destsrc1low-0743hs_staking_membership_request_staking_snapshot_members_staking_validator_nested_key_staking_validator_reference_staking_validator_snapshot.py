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
A = [-32768, 32767, -1, 0, -32768, 32767, 16384, -16384, 12345, -22222, 30000, -30000, 1, -2, 255, -256, 4096, -4096, 8192, -8192, 1000, -1000, 32766, -32767, 21845, -21846, 11111, -11111, 20000, -20000, 5, -5]
A2 = [32767, -32768, 0, -1, 16384, -16384, 32767, -32768, -30000, 30000, -22222, 12345, -2, 1, -256, 255, -8192, 8192, -4096, 4096, -1000, 1000, 32766, -32767, 11111, -11111, 21845, -21846, 20000, -20000, 5, -5]
B = [-32768, 32767, 32767, -32768, 32767, -32768, 16384, 16384, -12345, 22222, -30000, 30000, -1, 2, -255, 256, -4096, 4096, -8192, 8192, -1000, 1000, -32767, 32766, -21846, 21845, -11111, 11111, -20000, 20000, -5, 5]
OLD = [1000, 1137, 1274, 1411, 1548, 1685, 1822, 1959, 2096, 2233, 2370, 2507, 2644, 2781, 2918, 3055, 3192, 3329, 3466, 3603, 3740, 3877, 4014, 4151, 4288, 4425, 4562, 4699, 4836, 4973, 5110, 5247]
def model(a, b, old, mask, z):
    out = []
    for i in range(32):
        if mask >> i & 1: out.append(((a[i] * b[i]) >> 16) & 0xFFFF)
        elif z: out.append(0)
        else: out.append(old[i] & 0xFFFF)
    return pack(out)
ALL = (1 << 32) - 1
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 177, 101, 74, 229, 209], 2, ('x', 17), 50), ([98, 177, 101, 202, 229, 209], 2, ('x', 17), 58), ([98, 17, 125, 207, 229, 255], 15, ('x', 31), 15), ([98, 177, 5, 73, 229, 192], 0, ('x', 16), 241), ([98, 49, 85, 75, 229, 204], 9, ('x', 20), 83), ([98, 17, 13, 205, 229, 197], 8, ('x', 29), 237), ([98, 177, 117, 78, 229, 251], 7, ('x', 19), 22), ([98, 177, 45, 76, 229, 221], 3, ('x', 21), 164), ([98, 49, 77, 74, 229, 230], 12, ('x', 22), 98), ([98, 177, 109, 73, 229, 201], 1, ('x', 17), 33), ([98, 145, 61, 73, 229, 232], 5, ('x', 24), 129), ([98, 49, 69, 79, 229, 208], 10, ('x', 16), 119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmulhw", ("x", a), b, 64, cc, 6))
                base = [98,177,101,74,229,209]
                bad = []
                for idx, val in [(1,241),(1,161),(1,176),(1,178),(1,179),(2,229),(2,97),(2,100),(2,102),(2,103),(3,72),(3,10),(3,42),(3,106),(3,90),(3,66),(4,228),(4,230),(4,0),(5,17),(5,81),(5,145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAAAAAA, 0x55555555, (1 << 31) | 1, 0xFF, 0xFF << 24, 0xFF00FF00]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
                    m.step(dec(mod, [98,177,101,74,229,209]))
                    self.assertEqual(m.zmm[2], model(A, B, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(A, B, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
                    m.step(dec(mod, [98,177,101,202,229,209]))
                    self.assertEqual(m.zmm[2], model(A, B, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack(OLD), 0: pack(A2), 31: pack(B)})
                m.step(dec(mod, [98,17,125,207,229,255])); self.assertEqual(m.zmm[15], model(A2, B, OLD, ALL, 1))
                m = machine(mod, k={1: 0x55555555}, zmm={0: pack(OLD), 15: pack(A), 16: pack(B)})
                m.step(dec(mod, [98,177,5,73,229,192])); self.assertEqual(m.zmm[0], model(A, B, OLD, 0x55555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAA}, zmm={9: pack(OLD), 5: pack(A2), 20: pack(B)})
                m.step(dec(mod, [98,49,85,75,229,204])); self.assertEqual(m.zmm[9], model(A2, B, OLD, 0xAAAAAAAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack(OLD), 14: pack(A), 29: pack(B)})
                m.step(dec(mod, [98,17,13,205,229,197])); self.assertEqual(m.zmm[8], model(A, B, OLD, ALL, 1))
                m = machine(mod, k={2: ALL}, zmm={3: pack(OLD), 17: pack(B)})
                m.step(dec(mod, [98,177,101,74,229,217])); self.assertEqual(m.zmm[3], model(OLD, B, OLD, ALL, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,101,74,229,209]))
            lanes = [(m.zmm[2] >> (16 * i)) & 0xFFFF for i in range(32)]
            self.assertEqual(lanes, [16384, 16383, 65535, 0, 49152, 49152, 4096, 61440, 63210, 58000, 51803, 51803, 65535, 65535, 65535, 65535, 65280, 65280, 64512, 64512, 65520, 65520, 49153, 49153, 58254, 58254, 63652, 63652, 59432, 59432, 65535, 65535])
            self.assertEqual(lanes[:8], [16384, 16383, 65535, 0, 49152, 49152, 4096, 61440])
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(A2), 17: pack(B)})
            m.step(dec(mod, [98,177,101,74,229,209]))
            lanes = [(m.zmm[2] >> (16 * i)) & 0xFFFF for i in range(32)]
            self.assertEqual(lanes, [49152, 49152, 0, 0, 8191, 8192, 8191, 57344, 5651, 10172, 10172, 5651, 0, 0, 0, 0, 512, 512, 512, 512, 15, 15, 49153, 49153, 61832, 61832, 61832, 61832, 59432, 59432, 65535, 65535])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,101,74,229,209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,101,202,229,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 31}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,101,74,229,209]))
            self.assertEqual((m.zmm[2] >> 496) & 0xFFFF, 65535)
            self.assertEqual(m.zmm[2] & ((1 << 496) - 1), pack(OLD) & ((1 << 496) - 1))
if __name__ == "__main__": unittest.main()
