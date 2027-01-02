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
A = [200, 237, 18, 55, 92, 129, 166, 203, 240, 21, 58, 95, 132, 169, 206, 243, 24, 61, 98, 135, 172, 209, 246, 27, 64, 101, 138, 175, 212, 249, 30, 67, 104, 141, 178, 215, 252, 33, 70, 107, 144, 181, 218, 255, 36, 73, 110, 147, 184, 221, 2, 39, 76, 113, 150, 187, 224, 5, 42, 79, 116, 153, 190, 227]
A2 = [255, 0, 128, 127, 200, 100, 254, 1, 50, 79, 108, 137, 166, 195, 224, 253, 26, 55, 84, 113, 142, 171, 200, 229, 2, 31, 60, 89, 118, 147, 176, 205, 234, 7, 36, 65, 94, 123, 152, 181, 210, 239, 12, 41, 70, 99, 128, 157, 186, 215, 244, 17, 46, 75, 104, 133, 162, 191, 220, 249, 22, 51, 80, 109]
B = [100, 153, 206, 3, 56, 109, 162, 215, 12, 65, 118, 171, 224, 21, 74, 127, 180, 233, 30, 83, 136, 189, 242, 39, 92, 145, 198, 251, 48, 101, 154, 207, 4, 57, 110, 163, 216, 13, 66, 119, 172, 225, 22, 75, 128, 181, 234, 31, 84, 137, 190, 243, 40, 93, 146, 199, 252, 49, 102, 155, 208, 5, 58, 111]
OLD = [30, 47, 64, 81, 98, 115, 132, 149, 166, 183, 200, 217, 234, 251, 12, 29, 46, 63, 80, 97, 114, 131, 148, 165, 182, 199, 216, 233, 250, 11, 28, 45, 62, 79, 96, 113, 130, 147, 164, 181, 198, 215, 232, 249, 10, 27, 44, 61, 78, 95, 112, 129, 146, 163, 180, 197, 214, 231, 248, 9, 26, 43, 60, 77]
def model(a, b, old, mask, z):
    out = []
    for i in range(64):
        if mask >> i & 1: out.append(min(255, a[i] + b[i]))
        elif z: out.append(0)
        else: out.append(old[i])
    return pack(out)
ALL = (1 << 64) - 1
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,177,101,74,220,209],2,("x",17),50),([98,177,101,202,220,209],2,("x",17),58),([98,17,125,207,220,255],15,("x",31),15),([98,177,5,73,220,192],0,("x",16),241),([98,49,85,75,220,204],9,("x",20),83),([98,17,13,205,220,197],8,("x",29),237),([98,177,117,78,220,251],7,("x",19),22),([98,177,45,76,220,221],3,("x",21),164),([98,49,77,74,220,230],12,("x",22),98),([98,177,109,73,220,201],1,("x",17),33),([98,145,61,73,220,232],5,("x",24),129),([98,49,69,79,220,208],10,("x",16),119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpaddusb", ("x", a), b, 64, cc, 6))
                base = [98,177,101,74,220,209]
                bad = []
                for idx, val in [(1,241),(1,161),(1,178),(1,176),(1,179),(2,229),(2,97),(2,100),(2,102),(2,103),(3,72),(3,10),(3,26),(3,106),(3,90),(3,66),(4,219),(4,221),(4,0),(5,17),(5,81),(5,145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, (1<<63)|1, 0xFF, 0xFF<<56, 0xF0F0F0F0F0F0F0F0]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
                    m.step(dec(mod, [98,177,101,74,220,209]))
                    self.assertEqual(m.zmm[2], model(A, B, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(A, B, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
                    m.step(dec(mod, [98,177,101,202,220,209]))
                    self.assertEqual(m.zmm[2], model(A, B, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack(OLD), 0: pack(A2), 31: pack(B)})
                m.step(dec(mod, [98,17,125,207,220,255])); self.assertEqual(m.zmm[15], model(A2, B, OLD, ALL, 1))
                m = machine(mod, k={1: 0x5555555555555555}, zmm={0: pack(OLD), 15: pack(A), 16: pack(B)})
                m.step(dec(mod, [98,177,5,73,220,192])); self.assertEqual(m.zmm[0], model(A, B, OLD, 0x5555555555555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAAAAAAAAAA}, zmm={9: pack(OLD), 5: pack(A2), 20: pack(B)})
                m.step(dec(mod, [98,49,85,75,220,204])); self.assertEqual(m.zmm[9], model(A2, B, OLD, 0xAAAAAAAAAAAAAAAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack(OLD), 14: pack(A), 29: pack(B)})
                m.step(dec(mod, [98,17,13,205,220,197])); self.assertEqual(m.zmm[8], model(A, B, OLD, ALL, 1))
                m = machine(mod, k={2: ALL}, zmm={3: pack(OLD), 17: pack(B)})
                m.step(dec(mod, [98,177,101,74,220,217])); self.assertEqual(m.zmm[3], model(OLD, B, OLD, ALL, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,101,74,220,209]))
            lanes = [(m.zmm[2] >> (8 * i)) & 0xFF for i in range(64)]
            self.assertEqual(lanes, [255, 255, 224, 58, 148, 238, 255, 255, 252, 86, 176, 255, 255, 190, 255, 255, 204, 255, 128, 218, 255, 255, 255, 66, 156, 246, 255, 255, 255, 255, 184, 255, 108, 198, 255, 255, 255, 46, 136, 226, 255, 255, 240, 255, 164, 254, 255, 178, 255, 255, 192, 255, 116, 206, 255, 255, 255, 54, 144, 234, 255, 158, 248, 255])
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(A2), 17: pack(B)})
            m.step(dec(mod, [98,177,101,74,220,209]))
            lanes = [(m.zmm[2] >> (8 * i)) & 0xFF for i in range(64)]
            self.assertEqual(lanes, [255, 153, 255, 130, 255, 209, 255, 216, 62, 144, 226, 255, 255, 216, 255, 255, 206, 255, 114, 196, 255, 255, 255, 255, 94, 176, 255, 255, 166, 248, 255, 255, 238, 64, 146, 228, 255, 136, 218, 255, 255, 255, 34, 116, 198, 255, 255, 188, 255, 255, 255, 255, 86, 168, 250, 255, 255, 240, 255, 255, 230, 56, 138, 220])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,101,74,220,209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,101,202,220,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 63}, zmm={2: pack(OLD), 3: pack(A), 17: pack(B)})
            m.step(dec(mod, [98,177,101,74,220,209]))
            self.assertEqual((m.zmm[2] >> 504) & 0xFF, 255)
            self.assertEqual(m.zmm[2] & ((1 << 504) - 1), pack(OLD) & ((1 << 504) - 1))
if __name__ == "__main__": unittest.main()
