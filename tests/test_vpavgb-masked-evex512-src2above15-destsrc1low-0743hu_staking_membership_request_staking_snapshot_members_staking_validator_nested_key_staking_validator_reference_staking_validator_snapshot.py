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
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out
A = [128, 127, 255, 0, 159, 196, 233, 14, 51, 88, 125, 162, 199, 236, 17, 54, 91, 128, 165, 202, 239, 20, 57, 94, 131, 168, 205, 242, 23, 60, 97, 134, 171, 208, 245, 26, 63, 100, 137, 174, 211, 248, 29, 66, 103, 140, 177, 214, 251, 32, 69, 106, 143, 180, 217, 254, 35, 72, 109, 146, 183, 220, 1, 129]
A2 = [129, 1, 220, 183, 146, 109, 72, 35, 254, 217, 180, 143, 106, 69, 32, 251, 214, 177, 140, 103, 66, 29, 248, 211, 174, 137, 100, 63, 26, 245, 208, 171, 134, 97, 60, 23, 242, 205, 168, 131, 94, 57, 20, 239, 202, 165, 128, 91, 54, 17, 236, 199, 162, 125, 88, 51, 14, 233, 196, 159, 0, 255, 127, 128]
B = [127, 128, 0, 255, 156, 209, 6, 59, 112, 165, 218, 15, 68, 121, 174, 227, 24, 77, 130, 183, 236, 33, 86, 139, 192, 245, 42, 95, 148, 201, 254, 51, 104, 157, 210, 7, 60, 113, 166, 219, 16, 69, 122, 175, 228, 25, 78, 131, 184, 237, 34, 87, 140, 193, 246, 43, 96, 149, 202, 255, 52, 105, 158, 127]
OLD = [165, 166, 167, 168, 169, 170, 171, 172, 173, 174, 175, 176, 177, 178, 179, 180, 181, 182, 183, 184, 185, 186, 187, 188, 189, 190, 191, 192, 193, 194, 195, 196, 197, 198, 199, 200, 201, 202, 203, 204, 205, 206, 207, 208, 209, 210, 211, 212, 213, 214, 215, 216, 217, 218, 219, 220, 221, 222, 223, 224, 225, 226, 227, 228]
def model(a, b, old, mask, z):
    out = []
    for i in range(64):
        if mask >> i & 1: out.append((a[i] + b[i] + 1) >> 1)
        elif z: out.append(0)
        else: out.append(old[i])
    return pack(out)
ALL = (1 << 64) - 1
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 177, 101, 74, 224, 209], 2, ('x', 17), 50), ([98, 177, 101, 202, 224, 209], 2, ('x', 17), 58), ([98, 17, 125, 207, 224, 255], 15, ('x', 31), 15), ([98, 177, 5, 73, 224, 192], 0, ('x', 16), 241), ([98, 49, 85, 75, 224, 204], 9, ('x', 20), 83), ([98, 17, 13, 205, 224, 197], 8, ('x', 29), 237), ([98, 177, 117, 78, 224, 251], 7, ('x', 19), 22), ([98, 177, 45, 76, 224, 221], 3, ('x', 21), 164), ([98, 49, 77, 74, 224, 230], 12, ('x', 22), 98), ([98, 177, 109, 73, 224, 201], 1, ('x', 17), 33), ([98, 145, 61, 73, 224, 232], 5, ('x', 24), 129), ([98, 49, 69, 79, 224, 208], 10, ('x', 16), 119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpavgb", ("x", a), b, 64, cc, 6))
                base = [98,177,101,74,224,209]
                bad = []
                for idx, val in [(1,162),(1,178),(1,179),(1,176),(1,242),(2,229),(2,97),(2,100),(2,102),(2,103),(3,72),(3,10),(3,42),(3,106),(3,90),(3,66),(4,61),(4,59),(4,0),(5,17),(5,81),(5,145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, (1 << 63) | 1, 0xFF, 0xFF << 56, 0xFF00FF00FF00FF00]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
                    m.step(dec(mod, [98,177,101,74,224,209]))
                    self.assertEqual(m.zmm[2], model(A, B, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(A, B, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
                    m.step(dec(mod, [98,177,101,202,224,209]))
                    self.assertEqual(m.zmm[2], model(A, B, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack(OLD), 0: pack(A2), 31: pack(B)})
                m.step(dec(mod, [98,17,125,207,224,255])); self.assertEqual(m.zmm[15], model(A2, B, OLD, ALL, 1))
                m = machine(mod, k={1: 0x5555555555555555}, zmm={0: pack(OLD), 15: pack(A), 16: pack(B)})
                m.step(dec(mod, [98,177,5,73,224,192])); self.assertEqual(m.zmm[0], model(A, B, OLD, 0x5555555555555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAAAAAAAAAA}, zmm={9: pack(OLD), 5: pack(A2), 20: pack(B)})
                m.step(dec(mod, [98,49,85,75,224,204])); self.assertEqual(m.zmm[9], model(A2, B, OLD, 0xAAAAAAAAAAAAAAAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack(OLD), 14: pack(A), 29: pack(B)})
                m.step(dec(mod, [98,17,13,205,224,197])); self.assertEqual(m.zmm[8], model(A, B, OLD, ALL, 1))
                m = machine(mod, k={2: ALL}, zmm={3: pack(OLD), 17: pack(B)})
                m.step(dec(mod, [98,177,101,74,224,217])); self.assertEqual(m.zmm[3], model(OLD, B, OLD, ALL, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack([255, 0, 0] + [0] * 61), 17: pack([255, 1, 0] + [0] * 61)})
            m.step(dec(mod, [98,177,101,74,224,209]))
            self.assertEqual([(m.zmm[2] >> (8 * i)) & 0xFF for i in range(3)], [255, 1, 0])
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,101,74,224,209]))
            lanes = [(m.zmm[2] >> (8 * i)) & 0xFF for i in range(64)]
            self.assertEqual(lanes, [128, 128, 128, 128, 158, 203, 120, 37, 82, 127, 172, 89, 134, 179, 96, 141, 58, 103, 148, 193, 238, 27, 72, 117, 162, 207, 124, 169, 86, 131, 176, 93, 138, 183, 228, 17, 62, 107, 152, 197, 114, 159, 76, 121, 166, 83, 128, 173, 218, 135, 52, 97, 142, 187, 232, 149, 66, 111, 156, 201, 118, 163, 80, 128])
            self.assertEqual(lanes[:4], [128, 128, 128, 128])
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(A2), 17: pack(B)})
            m.step(dec(mod, [98,177,101,74,224,209]))
            lanes = [(m.zmm[2] >> (8 * i)) & 0xFF for i in range(64)]
            self.assertEqual(lanes, [128, 65, 110, 219, 151, 159, 39, 47, 183, 191, 199, 79, 87, 95, 103, 239, 119, 127, 135, 143, 151, 31, 167, 175, 183, 191, 71, 79, 87, 223, 231, 111, 119, 127, 135, 15, 151, 159, 167, 175, 55, 63, 71, 207, 215, 95, 103, 111, 119, 127, 135, 143, 151, 159, 167, 47, 55, 191, 199, 207, 26, 180, 143, 128])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,101,74,224,209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,101,202,224,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 63}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,101,74,224,209]))
            self.assertEqual((m.zmm[2] >> 504) & 0xFF, 128)
            self.assertEqual(m.zmm[2] & ((1 << 504) - 1), pack(OLD) & ((1 << 504) - 1))
if __name__ == "__main__": unittest.main()
