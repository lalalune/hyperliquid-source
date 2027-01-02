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
A = [0, 65535, 32768, 32767, 44021, 51940, 59859, 2242, 10161, 18080, 25999, 33918, 41837, 49756, 57675, 58, 7977, 15896, 23815, 31734, 39653, 47572, 55491, 63410, 5793, 13712, 21631, 29550, 37469, 45388, 53307, 61226]
A2 = [65535, 0, 1, 65534, 14485, 53678, 27335, 992, 40185, 13842, 53035, 26692, 349, 39542, 13199, 52392, 26049, 65242, 38899, 12556, 51749, 25406, 64599, 38256, 11913, 51106, 24763, 63956, 37613, 11270, 50463, 24120]
B = [65535, 0, 32767, 32768, 2703, 52281, 36323, 20366, 4408, 53986, 38028, 22070, 6112, 55690, 39733, 23775, 7817, 57395, 41437, 25479, 9521, 59100, 43142, 27184, 11226, 60804, 44846, 28888, 12931, 62509, 46551, 30593]
OLD = [40000, 40317, 40634, 40951, 41268, 41585, 41902, 42219, 42536, 42853, 43170, 43487, 43804, 44121, 44438, 44755, 45072, 45389, 45706, 46023, 46340, 46657, 46974, 47291, 47608, 47925, 48242, 48559, 48876, 49193, 49510, 49827]
def model(a, b, old, mask, z):
    out = []
    for i in range(32):
        if mask >> i & 1: out.append((a[i] + b[i] + 1) >> 1)
        elif z: out.append(0)
        else: out.append(old[i])
    return pack(out)
ALL = (1 << 32) - 1
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 177, 101, 74, 227, 209], 2, ('x', 17), 50), ([98, 177, 101, 202, 227, 209], 2, ('x', 17), 58), ([98, 17, 125, 207, 227, 255], 15, ('x', 31), 15), ([98, 177, 5, 73, 227, 192], 0, ('x', 16), 241), ([98, 49, 85, 75, 227, 204], 9, ('x', 20), 83), ([98, 17, 13, 205, 227, 197], 8, ('x', 29), 237), ([98, 177, 117, 78, 227, 251], 7, ('x', 19), 22), ([98, 177, 45, 76, 227, 221], 3, ('x', 21), 164), ([98, 49, 77, 74, 227, 230], 12, ('x', 22), 98), ([98, 177, 109, 73, 227, 201], 1, ('x', 17), 33), ([98, 145, 61, 73, 227, 232], 5, ('x', 24), 129), ([98, 49, 69, 79, 227, 208], 10, ('x', 16), 119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpavgw", ("x", a), b, 64, cc, 6))
                base = [98,177,101,74,227,209]
                bad = []
                for idx, val in [(1,161),(1,241),(1,178),(1,176),(1,179),(1,181),(1,185),(2,229),(2,97),(2,100),(2,102),(2,103),(3,72),(3,10),(3,42),(3,106),(3,90),(3,66),(4,226),(4,228),(4,0),(5,17),(5,81),(5,145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAAAAAA, 0x55555555, (1 << 31) | 1, 0xFF, 0xFF << 24, 0xFF00FF00]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
                    m.step(dec(mod, [98,177,101,74,227,209]))
                    self.assertEqual(m.zmm[2], model(A, B, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(A, B, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
                    m.step(dec(mod, [98,177,101,202,227,209]))
                    self.assertEqual(m.zmm[2], model(A, B, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack(OLD), 0: pack(A2), 31: pack(B)})
                m.step(dec(mod, [98,17,125,207,227,255])); self.assertEqual(m.zmm[15], model(A2, B, OLD, ALL, 1))
                m = machine(mod, k={1: 0x55555555}, zmm={0: pack(OLD), 15: pack(A), 16: pack(B)})
                m.step(dec(mod, [98,177,5,73,227,192])); self.assertEqual(m.zmm[0], model(A, B, OLD, 0x55555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAA}, zmm={9: pack(OLD), 5: pack(A2), 20: pack(B)})
                m.step(dec(mod, [98,49,85,75,227,204])); self.assertEqual(m.zmm[9], model(A2, B, OLD, 0xAAAAAAAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack(OLD), 14: pack(A), 29: pack(B)})
                m.step(dec(mod, [98,17,13,205,227,197])); self.assertEqual(m.zmm[8], model(A, B, OLD, ALL, 1))
                m = machine(mod, k={2: ALL}, zmm={3: pack(OLD), 17: pack(B)})
                m.step(dec(mod, [98,177,101,74,227,217])); self.assertEqual(m.zmm[3], model(OLD, B, OLD, ALL, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,101,74,227,209]))
            lanes = [(m.zmm[2] >> (16 * i)) & 0xFFFF for i in range(32)]
            self.assertEqual(lanes, [32768, 32768, 32768, 32768, 23362, 52111, 48091, 11304, 7285, 36033, 32014, 27994, 23975, 52723, 48704, 11917, 7897, 36646, 32626, 28607, 24587, 53336, 49317, 45297, 8510, 37258, 33239, 29219, 25200, 53949, 49929, 45910])
            self.assertEqual(lanes[:4], [32768, 32768, 32768, 32768])
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(A2), 17: pack(B)})
            m.step(dec(mod, [98,177,101,74,227,209]))
            lanes = [(m.zmm[2] >> (16 * i)) & 0xFFFF for i in range(32)]
            self.assertEqual(lanes, [65535, 0, 16384, 49151, 8594, 52980, 31829, 10679, 22297, 33914, 45532, 24381, 3231, 47616, 26466, 38084, 16933, 61319, 40168, 19018, 30635, 42253, 53871, 32720, 11570, 55955, 34805, 46422, 25272, 36890, 48507, 27357])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,101,74,227,209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,101,202,227,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 31}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,101,74,227,209]))
            self.assertEqual((m.zmm[2] >> 496) & 0xFFFF, 45910)
            self.assertEqual(m.zmm[2] & ((1 << 496) - 1), pack(OLD) & ((1 << 496) - 1))
if __name__ == "__main__": unittest.main()
