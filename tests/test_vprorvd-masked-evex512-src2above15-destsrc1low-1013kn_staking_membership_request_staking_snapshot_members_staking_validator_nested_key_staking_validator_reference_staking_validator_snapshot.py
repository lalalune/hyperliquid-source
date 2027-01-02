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
def enc(dest, src1, src2, k, z=0):
    # GNU as verified layout, e.g. enc(2,3,17,2) == 62 b2 65 4a 14 d1
    b1 = (0 if dest & 8 else 0x80) | (0 if src2 & 8 else 0x20) | 0x12
    b2 = ((~src1 & 15) << 3) | 0x05
    b3 = (z << 7) | 0x48 | k
    return [0x62, b1, b2, b3, 0x14, 0xC0 | ((dest & 7) << 3) | (src2 & 7)]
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
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
SRC1 = [0, 1, 0x80000000, 0xFFFFFFFF, 0x12345678, 0xDEADBEEF, 0x0000FFFF, 0xFFFF0000, 0xAAAAAAAA, 0x55555555, 0x80000001, 0x7FFFFFFF, 0x01020304, 0xF0E1D2C3, 0x00000003, 0xC0000000]
COUNTS = [0, 1, 31, 32, 33, 15, 16, 30, 2, 7, 8, 24, 63, 64, 0xFFFFFFFF, 0x20]
COUNTS_B = [31, 30, 1, 0, 17, 32, 33, 5, 12, 20, 28, 3, 40, 9, 14, 21]
OLD = [(i * 0x11111111 + 0x01010101) & 0xFFFFFFFF for i in range(16)]
def ror(v, c):
    c &= 31
    return v if c == 0 else ((v >> c) | (v << (32 - c))) & 0xFFFFFFFF
def model(src1, counts, old, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append(ror(src1[lane], counts[lane]))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
ALL = (1 << 16) - 1
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                self.assertEqual(enc(2, 3, 17, 2), [0x62, 0xB2, 0x65, 0x4A, 0x14, 0xD1])
                for dest, src1, src2, k, z in [(2,3,17,2,0),(2,3,17,2,1),(15,0,31,7,1),(0,15,16,1,0),(9,5,20,3,0),(8,14,29,5,1),(7,1,19,6,0),(3,10,21,4,0),(12,6,22,2,0),(1,2,17,1,0),(5,8,24,1,0),(10,7,16,7,0),(15,15,31,7,0),(0,0,16,1,1)]:
                    r = dec(mod, enc(dest, src1, src2, k, z))
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vprorvd", ("x", dest), ("x", src2), 4, k | z << 3 | src1 << 4, 6))
                base = enc(2, 3, 17, 2)
                bad = []
                for idx, val in [(1,0xF2),(1,0xA2),(1,0xBA),(1,0xB6),(1,0xB0),(1,0xB3),(2,0xE5),(2,0x61),(2,0x67),(2,0x64),(3,0x0A),(3,0x2A),(3,0x6A),(3,0x5A),(3,0x42),(3,0x48),(4,0x15),(4,0x13),(5,0x91),(5,0x51),(5,0x11)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x0FF0]:
                    for z in (0, 1):
                        m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(SRC1), 17: pack(COUNTS)})
                        m.step(dec(mod, enc(2, 3, 17, 2, z)))
                        self.assertEqual(m.zmm[2], model(SRC1, COUNTS, OLD, mask, z), (hex(mask), z))
                        self.assertEqual(m.xmm[2], model(SRC1, COUNTS, OLD, mask, z) & ((1 << 128) - 1), (hex(mask), z))
                m = machine(mod, k={7: ALL}, zmm={15: pack(OLD), 0: pack(SRC1), 31: pack(COUNTS_B)})
                m.step(dec(mod, enc(15, 0, 31, 7, 1))); self.assertEqual(m.zmm[15], model(SRC1, COUNTS_B, OLD, ALL, 1))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack(OLD), 15: pack(SRC1), 16: pack(COUNTS)})
                m.step(dec(mod, enc(0, 15, 16, 1))); self.assertEqual(m.zmm[0], model(SRC1, COUNTS, OLD, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack(OLD), 5: pack(SRC1), 20: pack(COUNTS_B)})
                m.step(dec(mod, enc(9, 5, 20, 3))); self.assertEqual(m.zmm[9], model(SRC1, COUNTS_B, OLD, 0xAAAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack(OLD), 14: pack(SRC1), 29: pack(COUNTS)})
                m.step(dec(mod, enc(8, 14, 29, 5, 1))); self.assertEqual(m.zmm[8], model(SRC1, COUNTS, OLD, ALL, 1))
                # dest aliases first source (zmm3): read before write, merging keeps rotated-source lanes where clear
                for mask, z in [(ALL, 0), (0xAAAA, 0), (0x5555, 1)]:
                    m = machine(mod, k={2: mask}, zmm={3: pack(SRC1), 17: pack(COUNTS)})
                    m.step(dec(mod, enc(3, 3, 17, 2, z)))
                    self.assertEqual(m.zmm[3], model(SRC1, COUNTS, SRC1, mask, z))
    def test_anchors(self):
        for mod in MODULES:
            def run(counts, mask, z=0):
                m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(SRC1), 17: pack(counts)})
                m.step(dec(mod, enc(2, 3, 17, 2, z))); return m.zmm[2]
            self.assertEqual(run([0]*16, ALL), pack(SRC1))
            self.assertEqual(run([32]*16, ALL), pack(SRC1))
            self.assertEqual(run([33]*16, ALL), pack([ror(v, 1) for v in SRC1]))
            self.assertEqual(run([31]*16, ALL), pack([ror(v, 31) for v in SRC1]))
            self.assertEqual(run(COUNTS, 0), pack(OLD))
            self.assertEqual(run(COUNTS, 0, 1), 0)
            # count masking: 0xFFFFFFFF & 31 == 31, lane 14 of COUNTS is that value
            lanes = [(run(COUNTS, ALL) >> (32*i)) & 0xFFFFFFFF for i in range(16)]
            self.assertEqual(lanes[0], SRC1[0]); self.assertEqual(lanes[3], SRC1[3])
            self.assertEqual(lanes[4], ror(SRC1[4], 1)); self.assertEqual(lanes[14], ror(SRC1[14], 31))
            self.assertEqual(run(COUNTS, 1 << 15) & ((1 << 480) - 1), pack(OLD) & ((1 << 480) - 1))
            self.assertEqual((run(COUNTS, 1 << 15) >> 480) & 0xFFFFFFFF, ror(SRC1[15], COUNTS[15]))
if __name__ == "__main__": unittest.main()
