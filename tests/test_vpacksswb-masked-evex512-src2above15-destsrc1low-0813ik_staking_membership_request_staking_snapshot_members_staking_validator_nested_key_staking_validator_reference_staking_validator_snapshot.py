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
def pack_bytes(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out
def pack_words(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
A = [32767, -32768, 128, -129, 127, -128, 0, -1, 1000, -1000, 64, -64, 255, -255, 42, -42, 1, 2, 3, 4, 5, 6, 7, 8, -10, -20, -30, -40, -50, -60, -70, -80]
A2 = [5, -5, 500, -500, 127, 128, -128, -129, 90, -90, 33, -33, 32767, -32768, 12, -12, 100, 110, 120, 126, -100, -110, -120, -126, 7, 14, 21, 28, -7, -14, -21, -28]
B = [-32768, 32767, -129, 128, -128, 127, -1, 0, -1000, 1000, -64, 64, -255, 255, -42, 42, 80, 70, 60, 50, 40, 30, 20, 10, 9, 18, 27, 36, 45, 54, 63, 72]
OLD = [165 + i for i in range(64)]
def sat(v):
    return max(-128, min(127, v)) & 0xFF
def model(a, b, old, mask, z):
    out = []
    for lane in range(64):
        if mask >> lane & 1:
            chunk, within = lane // 16, lane % 16
            out.append(sat(a[chunk * 8 + within]) if within < 8 else sat(b[chunk * 8 + within - 8]))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack_bytes(out)
ALL = (1 << 64) - 1
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 177, 101, 74, 99, 209], 2, ('x', 17), 50), ([98, 177, 101, 202, 99, 209], 2, ('x', 17), 58), ([98, 17, 125, 207, 99, 255], 15, ('x', 31), 15), ([98, 177, 5, 73, 99, 192], 0, ('x', 16), 241), ([98, 49, 85, 75, 99, 204], 9, ('x', 20), 83), ([98, 17, 13, 205, 99, 197], 8, ('x', 29), 237), ([98, 177, 117, 78, 99, 251], 7, ('x', 19), 22), ([98, 177, 45, 76, 99, 221], 3, ('x', 21), 164), ([98, 49, 77, 74, 99, 230], 12, ('x', 22), 98), ([98, 177, 109, 73, 99, 201], 1, ('x', 17), 33), ([98, 145, 61, 73, 99, 232], 5, ('x', 24), 129), ([98, 49, 69, 79, 99, 208], 10, ('x', 16), 119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpacksswb", ("x", a), b, 64, cc, 6))
                base = [98,177,101,74,99,209]
                bad = []
                for idx, val in [(1,161),(1,178),(1,179),(1,176),(1,241),(2,229),(2,97),(2,100),(2,102),(2,103),(3,72),(3,10),(3,42),(3,106),(3,90),(3,66),(4,100),(4,98),(4,0),(5,17),(5,81),(5,145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, (1 << 63) | 1, 0xFF, 0xFF << 56, 0xFF00FF00FF00FF00]:
                    m = machine(mod, k={2: mask}, zmm={2: pack_bytes(OLD), 3: pack_words(A), 17: pack_words(B)})
                    m.step(dec(mod, [98,177,101,74,99,209]))
                    self.assertEqual(m.zmm[2], model(A, B, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(A, B, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack_bytes(OLD), 3: pack_words(A), 17: pack_words(B)})
                    m.step(dec(mod, [98,177,101,202,99,209]))
                    self.assertEqual(m.zmm[2], model(A, B, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack_bytes(OLD), 0: pack_words(A2), 31: pack_words(B)})
                m.step(dec(mod, [98,17,125,207,99,255])); self.assertEqual(m.zmm[15], model(A2, B, OLD, ALL, 1))
                m = machine(mod, k={1: 0x5555555555555555}, zmm={0: pack_bytes(OLD), 15: pack_words(A), 16: pack_words(B)})
                m.step(dec(mod, [98,177,5,73,99,192])); self.assertEqual(m.zmm[0], model(A, B, OLD, 0x5555555555555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAAAAAAAAAA}, zmm={9: pack_bytes(OLD), 5: pack_words(A2), 20: pack_words(B)})
                m.step(dec(mod, [98,49,85,75,99,204])); self.assertEqual(m.zmm[9], model(A2, B, OLD, 0xAAAAAAAAAAAAAAAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack_bytes(OLD), 14: pack_words(A), 29: pack_words(B)})
                m.step(dec(mod, [98,17,13,205,99,197])); self.assertEqual(m.zmm[8], model(A, B, OLD, ALL, 1))
                # dest aliases src1 (zmm3), read before write
                m = machine(mod, k={2: ALL}, zmm={3: pack_words(A), 17: pack_words(B)})
                m.step(dec(mod, [98,177,101,74,99,217])); self.assertEqual(m.zmm[3], model(A, B, OLD, ALL, 0))
                m = machine(mod, k={2: 0xAAAAAAAAAAAAAAAA}, zmm={3: pack_words(A), 17: pack_words(B)})
                old_bytes = [(pack_words(A) >> (8 * i)) & 0xFF for i in range(64)]
                m.step(dec(mod, [98,177,101,74,99,217])); self.assertEqual(m.zmm[3], model(A, B, old_bytes, 0xAAAAAAAAAAAAAAAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            # saturation anchors: 32767->127, -32768->-128, 128->127, -129->-128
            m = machine(mod, k={2: ALL}, zmm={2: pack_bytes(OLD), 3: pack_words(A), 17: pack_words(B)})
            m.step(dec(mod, [98,177,101,74,99,209]))
            lanes = [(m.zmm[2] >> (8 * i)) & 0xFF for i in range(64)]
            self.assertEqual(lanes[:16], [127, 128, 127, 128, 127, 128, 0, 255, 128, 127, 128, 127, 128, 127, 255, 0])
            # per-128-bit chunk ordering, not src1 low half / src2 high half
            src1 = [11]*8 + [22]*8 + [33]*8 + [44]*8
            src2 = [55]*8 + [66]*8 + [77]*8 + [88]*8
            m = machine(mod, k={2: ALL}, zmm={2: pack_bytes(OLD), 3: pack_words(src1), 17: pack_words(src2)})
            m.step(dec(mod, [98,177,101,74,99,209]))
            lanes = [(m.zmm[2] >> (8 * i)) & 0xFF for i in range(64)]
            self.assertEqual(lanes, [11]*8 + [55]*8 + [22]*8 + [66]*8 + [33]*8 + [77]*8 + [44]*8 + [88]*8)
            m = machine(mod, k={2: 0}, zmm={2: pack_bytes(OLD), 3: pack_words(A), 17: pack_words(B)})
            m.step(dec(mod, [98,177,101,74,99,209])); self.assertEqual(m.zmm[2], pack_bytes(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack_bytes(OLD), 3: pack_words(A), 17: pack_words(B)})
            m.step(dec(mod, [98,177,101,202,99,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 63}, zmm={2: pack_bytes(OLD), 3: pack_words(A), 17: pack_words(B)})
            m.step(dec(mod, [98,177,101,74,99,209]))
            self.assertEqual((m.zmm[2] >> 504) & 0xFF, 72)
            self.assertEqual(m.zmm[2] & ((1 << 504) - 1), pack_bytes(OLD) & ((1 << 504) - 1))
if __name__ == "__main__": unittest.main()
