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
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out
def enc(d, s1, s2, k, z=0):
    p0 = ((0 if d & 8 else 0x80) | 0x40 | (0 if s2 & 8 else 0x20) | 0x01)
    p1 = 0x80 | (((~s1) & 0xF) << 3) | 0x05
    p2 = (z << 7) | 0x40 | k
    return [0x62, p0, p1, p2, 0x15, 0xC0 | ((d & 7) << 3) | (s2 & 7)]
A = [0xA000 + i for i in range(8)]
B = [0xB000 + i for i in range(8)]
OLD = [0xC000 + i for i in range(8)]
def model(mask, z):
    lanes = [A[1], B[1], A[3], B[3], A[5], B[5], A[7], B[7]]
    return pack([lanes[i] if mask >> i & 1 else (0 if z else OLD[i]) for i in range(8)])
ALL = 0xFF
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # GNU as verified anchors
                anchors = [([0x62,0xe1,0xd5,0x43,0x15,0xe4],20,21,4,3,0),
                           ([0x62,0xe1,0xd5,0xc3,0x15,0xe4],20,21,4,3,1),
                           ([0x62,0xe1,0xfd,0x41,0x15,0xc0],16,16,0,1,0),
                           ([0x62,0x41,0x85,0xc7,0x15,0xff],31,31,15,7,1),
                           ([0x62,0x41,0x95,0x45,0x15,0xc9],25,29,9,5,0),
                           ([0x62,0xc1,0xbd,0x42,0x15,0xd6],18,24,14,2,0)]
                for raw, d, s1, s2, k, z in anchors:
                    self.assertEqual(raw, enc(d, s1, s2, k, z))
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                                     ("vunpckhpd", ("x", d), ("x", s2), 8, k | z << 3 | s1 << 4, 6))
                for d in (16, 17, 23, 24, 30, 31):
                    for s1 in (16, 21, 24, 31):
                        for s2 in (0, 7, 8, 15):
                            for k, z in ((1, 0), (7, 1)):
                                r = dec(mod, enc(d, s1, s2, k, z))
                                self.assertEqual((r.op, r.a, r.b, r.cc),
                                                 ("vunpckhpd", ("x", d), ("x", s2), k | z << 3 | s1 << 4))
                base = enc(20, 21, 4, 3)
                bad = []
                for idx, val in [(1,0xf1),(1,0xa1),(1,0xe0),(1,0xe2),(1,0xe3),(1,0xe5),
                                 (2,0x55),(2,0xd4),(2,0xd6),(2,0xd7),(2,0xd1),
                                 (3,0x03),(3,0x23),(3,0x63),(3,0x53),(3,0x4b),(3,0x40),
                                 (4,0x14),(4,0x16),(4,0x12),(5,0x64),(5,0x24),(5,0xa4)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    try:
                        r = dec(mod, raw)
                    except Exception:
                        continue
                    self.assertNotEqual(r.op, "vunpckhpd", raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 1, 0x80, 0x3C]:
                    for z in (0, 1):
                        m = machine(mod, k={3: mask}, zmm={20: pack(OLD), 21: pack(A), 4: pack(B)})
                        m.step(dec(mod, enc(20, 21, 4, 3, z)))
                        self.assertEqual(m.zmm[20], model(mask, z), (hex(mask), z))
                        self.assertEqual(m.xmm[20], model(mask, z) & ((1 << 128) - 1))
                m = machine(mod, k={7: ALL}, zmm={31: pack(A), 15: pack(B)})
                m.step(dec(mod, enc(31, 31, 15, 7, 1)))
                self.assertEqual(m.zmm[31], pack([A[1], B[1], A[3], B[3], A[5], B[5], A[7], B[7]]))
                m = machine(mod, k={1: 0x55}, zmm={16: pack(OLD), 0: pack(B)})
                # dest aliases src1 (both zmm16): old/src1 read before write
                m.zmm[16] = pack(A); m.xmm[16] = pack(A) & ((1 << 128) - 1)
                m.step(dec(mod, enc(16, 16, 0, 1, 0)))
                lanes = [A[1], B[1], A[3], B[3], A[5], B[5], A[7], B[7]]
                self.assertEqual(m.zmm[16], pack([lanes[i] if 0x55 >> i & 1 else A[i] for i in range(8)]))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: ALL}, zmm={20: pack(OLD), 21: pack(A), 4: pack(B)})
            m.step(dec(mod, [0x62,0xe1,0xd5,0x43,0x15,0xe4]))
            self.assertEqual([(m.zmm[20] >> (64*i)) & 0xFFFFFFFFFFFFFFFF for i in range(8)],
                             [A[1], B[1], A[3], B[3], A[5], B[5], A[7], B[7]])
            m = machine(mod, k={3: 0}, zmm={20: pack(OLD), 21: pack(A), 4: pack(B)})
            m.step(dec(mod, enc(20, 21, 4, 3, 0))); self.assertEqual(m.zmm[20], pack(OLD))
            m = machine(mod, k={3: 0}, zmm={20: pack(OLD), 21: pack(A), 4: pack(B)})
            m.step(dec(mod, enc(20, 21, 4, 3, 1))); self.assertEqual(m.zmm[20], 0)
if __name__ == "__main__": unittest.main()
