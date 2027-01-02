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
def pack_dwords(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
def pack_words(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
A = [2147483647, -2147483648, 32768, -32769, 1111, -2222, 40000, -40000, 0, 1, -1, 32767, -32768, 123456, -123456, 999]
A2 = [-5, 5, 32767, -32768, 777, -888, 99999, -99999, 2147483647, -2147483648, 42, -42, 30000, -30000, 65535, -65536]
B = [100000, -100000, 12345, -12345, 3333, -4444, 50000, -50000, 7, -7, 20000, -20000, 2147483647, -2147483648, 32768, -32769]
OLD = [42240, 42497, 42754, 43011, 43268, 43525, 43782, 44039, 44296, 44553, 44810, 45067, 45324, 45581, 45838, 46095, 46352, 46609, 46866, 47123, 47380, 47637, 47894, 48151, 48408, 48665, 48922, 49179, 49436, 49693, 49950, 50207]
def model(a, b, old, mask, z):
    out = []
    for chunk in range(4):
        for j in range(8):
            i = chunk * 8 + j
            if mask >> i & 1:
                v = a[chunk * 4 + j] if j < 4 else b[chunk * 4 + j - 4]
                out.append(max(-32768, min(32767, v)) & 0xFFFF)
            elif z: out.append(0)
            else: out.append(old[i])
    return pack_words(out)
ALL = (1 << 32) - 1
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 177, 101, 74, 107, 209], 2, ('x', 17), 50), ([98, 177, 101, 202, 107, 209], 2, ('x', 17), 58), ([98, 17, 125, 207, 107, 255], 15, ('x', 31), 15), ([98, 177, 5, 73, 107, 192], 0, ('x', 16), 241), ([98, 49, 85, 75, 107, 204], 9, ('x', 20), 83), ([98, 17, 13, 205, 107, 197], 8, ('x', 29), 237), ([98, 177, 117, 78, 107, 251], 7, ('x', 19), 22), ([98, 177, 45, 76, 107, 221], 3, ('x', 21), 164), ([98, 49, 77, 74, 107, 230], 12, ('x', 22), 98), ([98, 177, 109, 73, 107, 201], 1, ('x', 17), 33), ([98, 145, 61, 73, 107, 232], 5, ('x', 24), 129), ([98, 49, 69, 79, 107, 208], 10, ('x', 16), 119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpackssdw", ("x", a), b, 32, cc, 6))
                base = [98,177,101,74,107,209]
                bad = []
                for idx, val in [(1,161),(1,178),(1,179),(1,176),(1,241),(2,229),(2,97),(2,100),(2,102),(2,103),(3,72),(3,10),(3,42),(3,106),(3,90),(3,66),(4,106),(4,108),(4,0),(5,17),(5,81),(5,145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAAAAAA, 0x55555555, (1 << 31) | 1, 0xFF, 0xFF << 24, 0xFF00FF00]:
                    m = machine(mod, k={2: mask}, zmm={2: pack_words(OLD), 3: pack_dwords(A), 17: pack_dwords(B)})
                    m.step(dec(mod, [98,177,101,74,107,209]))
                    self.assertEqual(m.zmm[2], model(A, B, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(A, B, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack_words(OLD), 3: pack_dwords(A), 17: pack_dwords(B)})
                    m.step(dec(mod, [98,177,101,202,107,209]))
                    self.assertEqual(m.zmm[2], model(A, B, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack_words(OLD), 0: pack_dwords(A2), 31: pack_dwords(B)})
                m.step(dec(mod, [98,17,125,207,107,255])); self.assertEqual(m.zmm[15], model(A2, B, OLD, ALL, 1))
                m = machine(mod, k={1: 0x55555555}, zmm={0: pack_words(OLD), 15: pack_dwords(A), 16: pack_dwords(B)})
                m.step(dec(mod, [98,177,5,73,107,192])); self.assertEqual(m.zmm[0], model(A, B, OLD, 0x55555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAA}, zmm={9: pack_words(OLD), 5: pack_dwords(A2), 20: pack_dwords(B)})
                m.step(dec(mod, [98,49,85,75,107,204])); self.assertEqual(m.zmm[9], model(A2, B, OLD, 0xAAAAAAAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack_words(OLD), 14: pack_dwords(A), 29: pack_dwords(B)})
                m.step(dec(mod, [98,17,13,205,107,197])); self.assertEqual(m.zmm[8], model(A, B, OLD, ALL, 1))
                m = machine(mod, k={2: ALL}, zmm={3: pack_dwords(A), 17: pack_dwords(B)})
                m.step(dec(mod, [98,177,101,74,107,217])); self.assertEqual(m.zmm[3], model(A, B, OLD, ALL, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack_words(OLD), 3: pack_dwords(A), 17: pack_dwords(B)})
            m.step(dec(mod, [98,177,101,74,107,209]))
            lanes = [(m.zmm[2] >> (16 * i)) & 0xFFFF for i in range(32)]
            self.assertEqual(lanes, [32767, 32768, 32767, 32768, 32767, 32768, 12345, 53191, 1111, 63314, 32767, 32768, 3333, 61092, 32767, 32768, 0, 1, 65535, 32767, 7, 65529, 20000, 45536, 32768, 32767, 32768, 999, 32767, 32768, 32767, 32768])
            # signed saturation anchors + per-chunk order: chunk0 src1 then src2, chunk1 likewise
            self.assertEqual(lanes[:8], [32767, 32768, 32767, 32768, 32767, 32768, 12345, 53191])
            self.assertEqual(lanes[8:16], [1111, 63314, 32767, 32768, 3333, 61092, 32767, 32768])
            m = machine(mod, k={2: ALL}, zmm={2: pack_words(OLD), 3: pack_dwords(A2), 17: pack_dwords(B)})
            m.step(dec(mod, [98,177,101,74,107,209]))
            lanes = [(m.zmm[2] >> (16 * i)) & 0xFFFF for i in range(32)]
            self.assertEqual(lanes, [65531, 5, 32767, 32768, 32767, 32768, 12345, 53191, 777, 64648, 32767, 32768, 3333, 61092, 32767, 32768, 32767, 32768, 42, 65494, 7, 65529, 20000, 45536, 30000, 35536, 32767, 32768, 32767, 32768, 32767, 32768])
            m = machine(mod, k={2: 0}, zmm={2: pack_words(OLD), 3: pack_dwords(A), 17: pack_dwords(B)})
            m.step(dec(mod, [98,177,101,74,107,209])); self.assertEqual(m.zmm[2], pack_words(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack_words(OLD), 3: pack_dwords(A), 17: pack_dwords(B)})
            m.step(dec(mod, [98,177,101,202,107,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 31}, zmm={2: pack_words(OLD), 3: pack_dwords(A), 17: pack_dwords(B)})
            m.step(dec(mod, [98,177,101,74,107,209]))
            self.assertEqual((m.zmm[2] >> 496) & 0xFFFF, 32768)
            self.assertEqual(m.zmm[2] & ((1 << 496) - 1), pack_words(OLD) & ((1 << 496) - 1))
if __name__ == "__main__": unittest.main()
