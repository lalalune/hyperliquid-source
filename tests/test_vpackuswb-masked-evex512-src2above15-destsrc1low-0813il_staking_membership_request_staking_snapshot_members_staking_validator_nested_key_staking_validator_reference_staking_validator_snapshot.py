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
def packw(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
S1 = [32767, -1, 255, 256, 0, -32768, 127, 128, 326, 423, -380, -283, -186, -89, 8, 105, 202, 299, 396, -407, -310, -213, -116, -19, 78, 175, 272, 369, -434, -337, -240, -143]
S2 = [-2, 300, 254, 1, 255, -100, 32767, 42, 31, -256, 357, 70, -217, 396, 109, -178, 435, 148, -139, -426, 187, -100, -387, 226, -61, -348, 265, -22, -309, 304, 17, -270]
OLD = [165, 166, 167, 168, 169, 170, 171, 172, 173, 174, 175, 176, 177, 178, 179, 180, 181, 182, 183, 184, 185, 186, 187, 188, 189, 190, 191, 192, 193, 194, 195, 196, 197, 198, 199, 200, 201, 202, 203, 204, 205, 206, 207, 208, 209, 210, 211, 212, 213, 214, 215, 216, 217, 218, 219, 220, 221, 222, 223, 224, 225, 226, 227, 228]
def sat(w): return 0 if w < 0 else 255 if w > 255 else w
def model(a, b, old, mask, z):
    out = []
    for chunk in range(4):
        for j in range(16):
            lane = chunk * 16 + j
            if mask >> lane & 1: out.append(sat((a if j < 8 else b)[chunk * 8 + (j & 7)]))
            elif z: out.append(0)
            else: out.append(old[lane])
    return pack(out)
ALL = (1 << 64) - 1
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 177, 101, 74, 103, 209], 2, ('x', 17), 50), ([98, 177, 101, 202, 103, 209], 2, ('x', 17), 58), ([98, 17, 125, 207, 103, 255], 15, ('x', 31), 15), ([98, 177, 5, 73, 103, 192], 0, ('x', 16), 241), ([98, 49, 85, 75, 103, 204], 9, ('x', 20), 83), ([98, 17, 13, 205, 103, 197], 8, ('x', 29), 237), ([98, 177, 117, 78, 103, 251], 7, ('x', 19), 22), ([98, 177, 45, 76, 103, 221], 3, ('x', 21), 164), ([98, 49, 77, 74, 103, 230], 12, ('x', 22), 98), ([98, 177, 109, 73, 103, 201], 1, ('x', 17), 33), ([98, 145, 61, 73, 103, 232], 5, ('x', 24), 129), ([98, 49, 69, 79, 103, 208], 10, ('x', 16), 119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpackuswb", ("x", a), b, 64, cc, 6))
                base = [98,177,101,74,103,209]
                bad = []
                for idx, val in [(1,161),(1,178),(1,179),(1,176),(1,241),(2,229),(2,97),(2,100),(2,102),(2,103),(3,72),(3,10),(3,42),(3,106),(3,90),(3,66),(4,102),(4,104),(4,0),(5,17),(5,81),(5,145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, (1 << 63) | 1, 0xFF, 0xFF << 56, 0xFF00FF00FF00FF00]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: packw(S1), 17: packw(S2)})
                    m.step(dec(mod, [98,177,101,74,103,209]))
                    self.assertEqual(m.zmm[2], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: packw(S1), 17: packw(S2)})
                    m.step(dec(mod, [98,177,101,202,103,209]))
                    self.assertEqual(m.zmm[2], model(S1, S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack(OLD), 0: packw(S2), 31: packw(S1)})
                m.step(dec(mod, [98,17,125,207,103,255])); self.assertEqual(m.zmm[15], model(S2, S1, OLD, ALL, 1))
                m = machine(mod, k={1: 0x5555555555555555}, zmm={0: pack(OLD), 15: packw(S1), 16: packw(S2)})
                m.step(dec(mod, [98,177,5,73,103,192])); self.assertEqual(m.zmm[0], model(S1, S2, OLD, 0x5555555555555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAAAAAAAAAA}, zmm={9: pack(OLD), 5: packw(S2), 20: packw(S1)})
                m.step(dec(mod, [98,49,85,75,103,204])); self.assertEqual(m.zmm[9], model(S2, S1, OLD, 0xAAAAAAAAAAAAAAAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack(OLD), 14: packw(S1), 29: packw(S2)})
                m.step(dec(mod, [98,17,13,205,103,197])); self.assertEqual(m.zmm[8], model(S1, S2, OLD, ALL, 1))
                oldb = [(packw(S1) >> (8 * i)) & 0xFF for i in range(64)]
                m = machine(mod, k={2: ALL}, zmm={3: packw(S1), 17: packw(S2)})
                m.step(dec(mod, [98,177,101,74,103,217])); self.assertEqual(m.zmm[3], model(S1, S2, oldb, ALL, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: packw(S1), 17: packw(S2)})
            m.step(dec(mod, [98,177,101,74,103,209]))
            lanes = [(m.zmm[2] >> (8 * i)) & 0xFF for i in range(64)]
            self.assertEqual(lanes, [255, 0, 255, 255, 0, 0, 127, 128, 0, 255, 254, 1, 255, 0, 255, 42, 255, 255, 0, 0, 0, 0, 8, 105, 31, 0, 255, 70, 0, 255, 109, 0, 202, 255, 255, 0, 0, 0, 0, 0, 255, 148, 0, 0, 187, 0, 0, 226, 78, 175, 255, 255, 0, 0, 0, 0, 0, 0, 255, 0, 0, 255, 17, 0])
            self.assertEqual(lanes[:8], [255, 0, 255, 255, 0, 0, 127, 128])
            self.assertEqual(lanes[8:16], [0, 255, 254, 1, 255, 0, 255, 42])
            for chunk in range(4):
                self.assertEqual(lanes[chunk*16:chunk*16+8], [sat(w) for w in S1[chunk*8:chunk*8+8]])
                self.assertEqual(lanes[chunk*16+8:chunk*16+16], [sat(w) for w in S2[chunk*8:chunk*8+8]])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: packw(S1), 17: packw(S2)})
            m.step(dec(mod, [98,177,101,74,103,209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: packw(S1), 17: packw(S2)})
            m.step(dec(mod, [98,177,101,202,103,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 63}, zmm={2: pack(OLD), 3: packw(S1), 17: packw(S2)})
            m.step(dec(mod, [98,177,101,74,103,209]))
            self.assertEqual((m.zmm[2] >> 504) & 0xFF, sat(S2[31]))
            self.assertEqual(m.zmm[2] & ((1 << 504) - 1), pack(OLD) & ((1 << 504) - 1))
if __name__ == "__main__": unittest.main()
