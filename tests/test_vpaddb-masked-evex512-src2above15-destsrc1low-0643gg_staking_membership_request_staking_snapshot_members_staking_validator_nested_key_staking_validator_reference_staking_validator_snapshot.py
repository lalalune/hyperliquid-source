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
DATA = [11, 48, 85, 122, 159, 196, 233, 14, 51, 88, 125, 162, 199, 236, 17, 54, 91, 128, 165, 202, 239, 20, 57, 94, 131, 168, 205, 242, 23, 60, 97, 134, 171, 208, 245, 26, 63, 100, 137, 174, 211, 248, 29, 66, 103, 140, 177, 214, 251, 32, 69, 106, 143, 180, 217, 254, 35, 72, 109, 146, 183, 220, 1, 38]
DATA2 = [255, 242, 229, 216, 203, 190, 177, 164, 151, 138, 125, 112, 99, 86, 73, 60, 47, 34, 21, 8, 251, 238, 225, 212, 199, 186, 173, 160, 147, 134, 121, 108, 95, 82, 69, 56, 43, 30, 17, 4, 247, 234, 221, 208, 195, 182, 169, 156, 143, 130, 117, 104, 91, 78, 65, 52, 39, 26, 13, 0, 243, 230, 217, 204]
IDX = [0, 1, 15, 128, 255, 143, 16, 127, 3, 2, 14, 129, 5, 240, 9, 8, 1, 2, 16, 128, 255, 143, 17, 128, 4, 3, 15, 129, 6, 240, 10, 9, 2, 3, 17, 128, 255, 143, 18, 129, 5, 4, 16, 129, 7, 240, 11, 10, 3, 4, 18, 128, 255, 143, 19, 130, 6, 5, 17, 129, 8, 240, 12, 11]
OLD = [192, 193, 194, 195, 196, 197, 198, 199, 200, 201, 202, 203, 204, 205, 206, 207, 208, 209, 210, 211, 212, 213, 214, 215, 216, 217, 218, 219, 220, 221, 222, 223, 224, 225, 226, 227, 228, 229, 230, 231, 232, 233, 234, 235, 236, 237, 238, 239, 240, 241, 242, 243, 244, 245, 246, 247, 248, 249, 250, 251, 252, 253, 254, 255]
def model(data, idx, old, mask, z):
    out = []
    for i in range(64):
        if mask >> i & 1:
            out.append((data[i] + idx[i]) & 0xFF)
        elif z: out.append(0)
        else: out.append(old[i])
    return pack(out)
ALL = (1 << 64) - 1
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,177,101,74,252,209],2,("x",17),50),([98,177,101,202,252,209],2,("x",17),58),([98,17,125,207,252,255],15,("x",31),15),([98,177,5,73,252,192],0,("x",16),241),([98,49,85,75,252,204],9,("x",20),83),([98,17,13,205,252,197],8,("x",29),237),([98,177,117,78,252,251],7,("x",19),22),([98,177,45,76,252,221],3,("x",21),164),([98,49,77,74,252,230],12,("x",22),98),([98,177,109,73,252,201],1,("x",17),33),([98,145,61,73,252,232],5,("x",24),129),([98,49,69,79,252,208],10,("x",16),119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpaddb", ("x", a), b, 64, cc, 6))
                base = [98,177,101,74,252,209]
                bad = []
                for idx, val in [(1,241),(1,161),(1,178),(1,179),(1,176),(1,185),(1,181),(2,229),(2,97),(2,100),(2,102),(2,103),(3,42),(3,10),(3,106),(3,66),(3,72),(3,234),(4,0),(4,1),(4,255),(4,117),(5,17),(5,81),(5,145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, 0x8000000000000001, 0x00000000FFFFFFFF, 0xFFFFFFFF00000000, 0xF0F0F0F0F0F0F0F0]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(DATA), 17: pack(IDX)})
                    m.step(dec(mod, [98,177,101,74,252,209]))
                    self.assertEqual(m.zmm[2], model(DATA, IDX, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(DATA, IDX, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(DATA), 17: pack(IDX)})
                    m.step(dec(mod, [98,177,101,202,252,209]))
                    self.assertEqual(m.zmm[2], model(DATA, IDX, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack(OLD), 0: pack(DATA2), 31: pack(IDX)})
                m.step(dec(mod, [98,17,125,207,252,255])); self.assertEqual(m.zmm[15], model(DATA2, IDX, OLD, ALL, 1))
                m = machine(mod, k={1: 0x5555555555555555}, zmm={0: pack(OLD), 15: pack(DATA), 16: pack(IDX)})
                m.step(dec(mod, [98,177,5,73,252,192])); self.assertEqual(m.zmm[0], model(DATA, IDX, OLD, 0x5555555555555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAAAAAAAAAA}, zmm={9: pack(OLD), 5: pack(DATA2), 20: pack(IDX)})
                m.step(dec(mod, [98,49,85,75,252,204])); self.assertEqual(m.zmm[9], model(DATA2, IDX, OLD, 0xAAAAAAAAAAAAAAAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack(OLD), 14: pack(DATA), 29: pack(IDX)})
                m.step(dec(mod, [98,17,13,205,252,197])); self.assertEqual(m.zmm[8], model(DATA, IDX, OLD, ALL, 1))
                # dest aliases first source: read before write
                m = machine(mod, k={2: ALL}, zmm={3: pack(OLD), 17: pack(IDX)})
                m.step(dec(mod, [98,177,101,74,252,217])); self.assertEqual(m.zmm[3], model(OLD, IDX, OLD, ALL, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(DATA), 17: pack(IDX)})
            m.step(dec(mod, [98,177,101,74,252,209]))
            lanes = [(m.zmm[2] >> (8 * i)) & 0xFF for i in range(64)]
            self.assertEqual(lanes, [11, 49, 100, 250, 158, 83, 249, 141, 54, 90, 139, 35, 204, 220, 26, 62, 92, 130, 181, 74, 238, 163, 74, 222, 135, 171, 220, 115, 29, 44, 107, 143, 173, 211, 6, 154, 62, 243, 155, 47, 216, 252, 45, 195, 110, 124, 188, 224, 254, 36, 87, 234, 142, 67, 236, 128, 41, 77, 126, 19, 191, 204, 13, 49])
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(DATA2), 17: pack(IDX)})
            m.step(dec(mod, [98,177,101,74,252,209]))
            lanes = [(m.zmm[2] >> (8 * i)) & 0xFF for i in range(64)]
            self.assertEqual(lanes, [255, 243, 244, 88, 202, 77, 193, 35, 154, 140, 139, 241, 104, 70, 82, 68, 48, 36, 37, 136, 250, 125, 242, 84, 203, 189, 188, 33, 153, 118, 131, 117, 97, 85, 86, 184, 42, 173, 35, 133, 252, 238, 237, 81, 202, 166, 180, 166, 146, 134, 135, 232, 90, 221, 84, 182, 45, 31, 30, 129, 251, 214, 229, 215])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(DATA), 17: pack(IDX)})
            m.step(dec(mod, [98,177,101,74,252,209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(DATA), 17: pack(IDX)})
            m.step(dec(mod, [98,177,101,202,252,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 63}, zmm={2: pack(OLD), 3: pack(DATA), 17: pack(IDX)})
            m.step(dec(mod, [98,177,101,74,252,209]))
            self.assertEqual((m.zmm[2] >> 504) & 0xFF, 49)
            self.assertEqual(m.zmm[2] & ((1 << 504) - 1), pack(OLD) & ((1 << 504) - 1))
if __name__ == "__main__": unittest.main()
