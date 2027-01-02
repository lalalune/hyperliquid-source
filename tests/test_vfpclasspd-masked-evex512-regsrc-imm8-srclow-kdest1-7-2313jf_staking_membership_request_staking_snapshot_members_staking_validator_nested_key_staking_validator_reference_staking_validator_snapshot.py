import struct, sys, unittest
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
def dbits(x): return struct.unpack("<Q", struct.pack("<d", x))[0]
def classes(bits):
    sign, exp, frac = bits >> 63, bits >> 52 & 0x7FF, bits & ((1 << 52) - 1)
    if exp == 0x7FF and frac: return 1 if frac >> 51 else 0x80
    if exp == 0 and not frac: return 4 if sign else 2
    if exp == 0x7FF: return 0x10 if sign else 8
    return (0x20 if exp == 0 else 0) | (0x40 if sign else 0)
SRC = [0x7FF8000000000000, 0, 0x8000000000000000, 0x7FF0000000000000, 0xFFF0000000000000, 1, dbits(-2.0), 0x7FF0000000000001]
SRC2 = [dbits(2.0), 0x8000000000000001, dbits(-0.5), 0x000FFFFFFFFFFFFF, dbits(1.0), 0xFFF8000000000000, 0x7FF4000000000000, dbits(-100.0)]
def model(src, old, mask, imm):
    out = 0
    for i in range(8):
        bit = (1 if classes(src[i]) & imm else 0) if mask >> i & 1 else old >> i & 1
        out |= bit << i
    return out
BASE = [98, 243, 253, 75, 102, 212, 90]
class MaskedEvex512SrcLowKdest(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 243, 253, 75, 102, 212, 90],2,4,723), ([98, 243, 253, 73, 102, 200, 0],1,0,1), ([98, 211, 253, 79, 102, 255, 255],7,15,2047), ([98, 211, 253, 77, 102, 220, 129],3,12,1037), ([98, 211, 253, 78, 102, 225, 32],4,9,262), ([98, 211, 253, 74, 102, 232, 64],5,8,514), ([98, 243, 253, 76, 102, 247, 1],6,7,12), ([98, 211, 253, 79, 102, 214, 128],2,14,1031), ([98, 211, 253, 79, 102, 207, 85],1,15,687), ([98, 243, 253, 73, 102, 248, 170],7,0,1361), ([98, 243, 253, 75, 102, 219, 15],3,3,123), ([98, 211, 253, 77, 102, 242, 195],6,10,1565)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vfpclasspd", ("k", a), ("x", b), 8, cc, 7))
                bad = []
                for idx, val in [(1,0x93),(1,0xB3),(1,0x73),(1,0xC3),(1,0xF2),(1,0xF0),(2,0xFC),(2,0xFE),(2,0xFF),(2,0x7D),(2,0xF5),(2,0xED),(3,0x48),(3,0xCB),(3,0x0B),(3,0x2B),(3,0x6B),(3,0x5B),(3,0x43),(4,0x65),(4,0x67),(5,0xC4),(5,0x94),(5,0x54),(5,0x14)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for src in (SRC, SRC2):
                    for imm in [0,1,2,4,8,0x10,0x20,0x40,0x80,0x55,0xAA,0x5A,0xFF]:
                        for mask in [0,0xFF,0xAA,0x55,0x81,0x0F,1,0x80]:
                            m = machine(mod, k={2: 0x1A5, 3: mask}, zmm={4: pack(src)})
                            m.step(dec(mod, [98, 243, 253, 75, 102, 212, 0][:-1] + [imm]))
                            self.assertEqual(m.k[2], model(src, 0xA5, mask, imm), (hex(imm), hex(mask)))
                # dest aliases writemask, src at both ends of 0-15
                m = machine(mod, k={7: 0xFF}, zmm={15: pack(SRC)})
                m.step(dec(mod, [98, 211, 253, 79, 102, 255, 255])); self.assertEqual(m.k[7], 0xFF)
                m = machine(mod, k={1: 0x55}, zmm={0: pack(SRC)})
                m.step(dec(mod, [98, 243, 253, 73, 102, 200, 255])); self.assertEqual(m.k[1], model(SRC, 0x55, 0x55, 255))
    def test_anchors(self):
        for mod in MODULES:
            # each single imm bit picks exactly its lane in SRC
            for i in range(8):
                m = machine(mod, k={2: 0, 3: 0xFF}, zmm={4: pack(SRC)})
                m.step(dec(mod, [98, 243, 253, 75, 102, 212, 0][:-1] + [1 << i]))
                self.assertEqual(m.k[2], 1 << i, i)
            # negative denormal matches bits 5+6, positive normal none (SRC2 lanes 1 and 0)
            for imm, want in [(0x20,0b00001010),(0x40,0b10000110),(0x01,0b00100000),(0x80,0b01000000),(0xFF,0b11101110)]:
                m = machine(mod, k={2: 0, 3: 0xFF}, zmm={4: pack(SRC2)})
                m.step(dec(mod, [98, 243, 253, 75, 102, 212, 0][:-1] + [imm])); self.assertEqual(m.k[2], want, hex(imm))
            # mask 0 preserves old low 8, upper zeroed
            m = machine(mod, k={2: 0x1A5, 3: 0}, zmm={4: pack(SRC)})
            m.step(dec(mod, [98, 243, 253, 75, 102, 212, 255])); self.assertEqual(m.k[2], 0xA5)
if __name__ == "__main__": unittest.main()
