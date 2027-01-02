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
def enc(d, s1, s2, aaa, z=0):
    return [0x62, (0 if d & 8 else 0x80) | 0x40 | (0 if s2 & 8 else 0x20) | 1,
            0x80 | (((~s1) & 0xF) << 3) | 5, (z << 7) | 0x40 | aaa, 0x14,
            0xC0 | ((d & 7) << 3) | (s2 & 7)]
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out
A = [0xA000 + i for i in range(8)]; B = [0xB000 + i for i in range(8)]; OLD = [0xC000 + i for i in range(8)]
def model(mask, z):
    return pack([(A[lane & ~1] if lane % 2 == 0 else B[lane & ~1]) if mask >> lane & 1 else (0 if z else OLD[lane]) for lane in range(8)])
ALL = 0xFF
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # GNU as verified anchors
                self.assertEqual(enc(20, 21, 4, 3), [0x62, 0xE1, 0xD5, 0x43, 0x14, 0xE4])
                self.assertEqual(enc(20, 21, 4, 3, 1), [0x62, 0xE1, 0xD5, 0xC3, 0x14, 0xE4])
                self.assertEqual(enc(16, 16, 0, 1), [0x62, 0xE1, 0xFD, 0x41, 0x14, 0xC0])
                self.assertEqual(enc(31, 31, 15, 7, 1), [0x62, 0x41, 0x85, 0xC7, 0x14, 0xFF])
                self.assertEqual(enc(25, 29, 9, 5), [0x62, 0x41, 0x95, 0x45, 0x14, 0xC9])
                for d, s1, s2, aaa, z in [(20,21,4,3,0),(20,21,4,3,1),(16,16,0,1,0),(31,31,15,7,1),(25,29,9,5,0),(17,18,7,2,0),(23,24,11,6,0),(27,28,2,4,1),(30,16,8,1,0),(19,31,13,7,0)]:
                    r = dec(mod, enc(d, s1, s2, aaa, z))
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vunpcklpd", ("x", d), ("x", s2), 8, aaa | z << 3 | s1 << 4, 6))
                base = enc(20, 21, 4, 3); bad = []
                for idx, val in [(1,0xF1),(1,0xA1),(1,0xE0),(1,0xE2),(1,0xE3),(1,0xE5),(2,0x55),(2,0xD4),(2,0xD6),(2,0xD7),(2,0xD1),(3,0x40),(3,0x03),(3,0x23),(3,0x63),(3,0x53),(3,0x4B),(4,0x13),(4,0x15),(4,0xC6),(5,0x64),(5,0x24),(5,0xA4)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 1, 1 << 7, 0x3C]:
                    for z in (0, 1):
                        m = machine(mod, k={3: mask}, zmm={20: pack(OLD), 21: pack(A), 4: pack(B)})
                        m.step(dec(mod, enc(20, 21, 4, 3, z)))
                        self.assertEqual(m.zmm[20], model(mask, z), (hex(mask), z))
                        self.assertEqual(m.xmm[20], model(mask, z) & ((1 << 128) - 1), (hex(mask), z))
                m = machine(mod, k={7: ALL}, zmm={31: pack(A), 15: pack(B)})
                m.step(dec(mod, enc(31, 31, 15, 7, 1))); self.assertEqual(m.zmm[31], model(ALL, 1))
                m = machine(mod, k={1: 0x55}, zmm={30: pack(OLD), 16: pack(A), 8: pack(B)})
                m.step(dec(mod, enc(30, 16, 8, 1))); self.assertEqual(m.zmm[30], model(0x55, 0))
                m = machine(mod, k={5: 0xAA}, zmm={25: pack(OLD), 29: pack(A), 9: pack(B)})
                m.step(dec(mod, enc(25, 29, 9, 5))); self.assertEqual(m.zmm[25], model(0xAA, 0))
                # destination aliasing first source: old dest is A
                m = machine(mod, k={3: 0xAA}, zmm={20: pack(A), 4: pack(B)})
                m.step(dec(mod, enc(20, 20, 4, 3)))
                self.assertEqual(m.zmm[20], pack([A[l] if l % 2 == 0 else B[l & ~1] for l in range(8)]))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: ALL}, zmm={20: pack(OLD), 21: pack(A), 4: pack(B)})
            m.step(dec(mod, enc(20, 21, 4, 3)))
            lanes = [(m.zmm[20] >> (64 * i)) & 0xFFFFFFFFFFFFFFFF for i in range(8)]
            self.assertEqual(lanes, [A[0], B[0], A[2], B[2], A[4], B[4], A[6], B[6]])
            m = machine(mod, k={3: 0}, zmm={20: pack(OLD), 21: pack(A), 4: pack(B)})
            m.step(dec(mod, enc(20, 21, 4, 3))); self.assertEqual(m.zmm[20], pack(OLD))
            m = machine(mod, k={3: 0}, zmm={20: pack(OLD), 21: pack(A), 4: pack(B)})
            m.step(dec(mod, enc(20, 21, 4, 3, 1))); self.assertEqual(m.zmm[20], 0)
if __name__ == "__main__": unittest.main()
