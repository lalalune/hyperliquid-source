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
def enc(dest, src1, src2, aaa, z=0):
    b1 = ((0 if dest & 8 else 0x80) | (0 if src2 & 8 else 0x20) | 0x12)
    b2 = (((~src1) & 0xF) << 3) | 0x05
    b3 = (z << 7) | 0x48 | aaa
    return [0x62, b1, b2, b3, 0x15, 0xC0 | ((dest & 7) << 3) | (src2 & 7)]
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
SRC1 = [0, 1, 0x80000000, 0x12345678, 0xDEADBEEF, 0xAAAAAAAA, 0x55555555, 0xFFFFFFFF, 0x00010001, 0xFF00FF00, 0x0F0F0F0F, 0x80000001, 0x40000000, 0x00000002, 0xC0000000, 0x13579BDF]
COUNTS = [0, 1, 31, 32, 33, 63, 64, 7, 8, 15, 16, 30, 2, 0xFFFFFFFF, 0x20, 0x21]
SRC2 = COUNTS[:]
SRC2B = [31, 0, 1, 17, 32, 33, 5, 28, 3, 12, 20, 0, 31, 9, 14, 25]
OLD = [(0x11111111 * (i + 1)) & 0xFFFFFFFF for i in range(16)]
def rol(v, c):
    c &= 31
    return (((v << c) | (v >> ((32 - c) & 31))) & 0xFFFFFFFF) if c else v
def model(src1, src2, old, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append(rol(src1[lane], src2[lane]))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
ALL = (1 << 16) - 1
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        variants = [(2,3,17,2,0),(2,3,17,2,1),(15,0,31,7,1),(0,15,16,1,0),(9,5,20,3,0),(8,14,29,5,1),(7,1,19,6,0),(3,10,21,4,0),(12,6,22,2,0),(1,2,17,1,0),(5,8,24,1,0),(10,7,16,7,0),(15,15,31,7,0),(0,0,16,1,1)]
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                self.assertEqual(enc(2,3,17,2), [0x62,0xB2,0x65,0x4A,0x15,0xD1])
                for dest, src1, src2, aaa, z in variants:
                    r = dec(mod, enc(dest, src1, src2, aaa, z))
                    cc = aaa | (z << 3) | (src1 << 4)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vprolvd", ("x", dest), ("x", src2), 4, cc, 6))
                base = enc(2,3,17,2)
                bad = []
                # byte1 mm/R-prime/X, byte2 W/pp/reserved, byte3 L'L/b/V-prime/aaa=0, opcode, mod!=3
                for idx, val in [(1,0xB1),(1,0xB3),(1,0xA2),(1,0xF2),(2,0xE5),(2,0x64),(2,0x66),(2,0x61),(3,0x0A),(3,0x2A),(3,0x6A),(3,0x5A),(3,0x42),(3,0x48),(4,0x14),(4,0x16),(4,0x00),(5,0x51),(5,0x91),(5,0x11)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF2] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, (1 << 15) | 1, 0xFF, 0xFF00, 0x0F0F]:
                    for z in (0, 1):
                        m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(SRC1), 17: pack(SRC2)})
                        m.step(dec(mod, enc(2,3,17,2,z)))
                        exp = model(SRC1, SRC2, OLD, mask, z)
                        self.assertEqual(m.zmm[2], exp, (hex(mask), z))
                        self.assertEqual(m.xmm[2], exp & ((1 << 128) - 1), (hex(mask), z))
                m = machine(mod, k={7: ALL}, zmm={15: pack(OLD), 0: pack(SRC1), 31: pack(SRC2B)})
                m.step(dec(mod, enc(15,0,31,7,1))); self.assertEqual(m.zmm[15], model(SRC1, SRC2B, OLD, ALL, 1))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack(OLD), 15: pack(SRC1), 16: pack(SRC2)})
                m.step(dec(mod, enc(0,15,16,1,0))); self.assertEqual(m.zmm[0], model(SRC1, SRC2, OLD, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack(OLD), 5: pack(SRC1), 20: pack(SRC2B)})
                m.step(dec(mod, enc(9,5,20,3,0))); self.assertEqual(m.zmm[9], model(SRC1, SRC2B, OLD, 0xAAAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack(OLD), 14: pack(SRC1), 29: pack(SRC2)})
                m.step(dec(mod, enc(8,14,29,5,1))); self.assertEqual(m.zmm[8], model(SRC1, SRC2, OLD, ALL, 1))
                # dest aliases first source (zmm3): read before write
                for mask, z in [(ALL,0),(0xAAAA,0),(0xAAAA,1),(0,0)]:
                    m = machine(mod, k={2: mask}, zmm={3: pack(SRC1), 17: pack(SRC2)})
                    m.step(dec(mod, enc(3,3,17,2,z))); self.assertEqual(m.zmm[3], model(SRC1, SRC2, SRC1, mask, z))
    def test_anchors(self):
        for mod in MODULES:
            # count 0 identity, 31, 32 wraps to 0, 33 wraps to 1 (lanes 0,2,3,4 of SRC2=0,31,32,33)
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(SRC1), 17: pack(SRC2)})
            m.step(dec(mod, enc(2,3,17,2,0)))
            lanes = [(m.zmm[2] >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
            self.assertEqual(lanes[0], rol(SRC1[0], 0))
            self.assertEqual(lanes[1], rol(1, 1))
            self.assertEqual(lanes[2], rol(0x80000000, 31))
            self.assertEqual(lanes[2], 0x40000000)
            self.assertEqual(lanes[3], SRC1[3])  # count 32 & 31 == 0
            self.assertEqual(lanes[4], rol(SRC1[4], 1))  # count 33 & 31 == 1
            self.assertEqual(lanes[5], rol(SRC1[5], 31))  # 63 & 31
            self.assertEqual(lanes[6], SRC1[6])  # 64 & 31 == 0
            # mask 0 merging keeps old dest, zeroing clears
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(SRC1), 17: pack(SRC2)})
            m.step(dec(mod, enc(2,3,17,2,0))); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(SRC1), 17: pack(SRC2)})
            m.step(dec(mod, enc(2,3,17,2,1))); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 15}, zmm={2: pack(OLD), 3: pack(SRC1), 17: pack(SRC2)})
            m.step(dec(mod, enc(2,3,17,2,0)))
            self.assertEqual((m.zmm[2] >> 480) & 0xFFFFFFFF, rol(SRC1[15], SRC2[15]))
            self.assertEqual(m.zmm[2] & ((1 << 480) - 1), pack(OLD) & ((1 << 480) - 1))
if __name__ == "__main__": unittest.main()
