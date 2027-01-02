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
def gfmul(a, b):
    # Independent model: carryless polynomial product, then
    # long-division reduction modulo 0x11b.
    p = 0
    for i in range(8):
        if (b >> i) & 1: p ^= a << i
    for deg in range(14, 7, -1):
        if (p >> deg) & 1: p ^= 0x11B << (deg - 8)
    return p & 0xFF
SRC1 = [0x57, 0, 1, 0xFF, 2, 0x80, 0x1B, 0x53] + [(i * 37 + 11) & 0xFF for i in range(56)]
SRC2 = [0x83, 0xFF, 0xA5, 1, 0x80, 2, 0xFF, 0xCA] + [(i * 91 + 7) & 0xFF for i in range(56)]
SRC2B = [(0xC8 - i * 29) & 0xFF for i in range(64)]
OLD = [(i * 53 + 7) & 0xFF for i in range(64)]
def model(src2, src1, old, mask, z):
    out = []
    for lane in range(64):
        if mask >> lane & 1: out.append(gfmul(src1[lane], src2[lane]))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack_bytes(out)
ALL = (1 << 64) - 1
def enc(dest, src1, src2, aaa, z):
    b1 = (0 if dest & 8 else 0x80) | (0 if src2 & 8 else 0x20) | 0x12
    b2 = ((~src1 & 0xF) << 3) | 0x05
    b3 = (z << 7) | 0x48 | aaa
    return [0x62, b1, b2, b3, 0xCF, 0xC0 | ((dest & 7) << 3) | (src2 & 7)]
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,178,101,74,207,209], 2, ('x', 17), 50), ([98,178,101,202,207,209], 2, ('x', 17), 58), ([98,18,125,207,207,255], 15, ('x', 31), 15), ([98,178,5,73,207,192], 0, ('x', 16), 241), ([98,50,85,75,207,204], 9, ('x', 20), 83), ([98,18,13,205,207,197], 8, ('x', 29), 237)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vgf2p8mulb", ("x", a), b, 1, cc, 6))
                for dest, src1, src2, aaa, z in [(1,2,17,1,0),(7,1,19,6,0),(3,10,21,4,0),(12,6,22,2,0),(5,8,24,1,0),(10,7,16,7,0),(15,15,31,7,1),(0,0,16,1,1),(8,9,24,3,1),(6,13,30,5,0)]:
                    r = dec(mod, enc(dest, src1, src2, aaa, z))
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vgf2p8mulb", ("x", dest), ("x", src2), 1, aaa | z << 3 | src1 << 4, 6))
                base = [98,178,101,74,207,209]
                bad = []
                for idx, val in [(1,242),(1,162),(1,179),(1,177),(1,176),(1,186),(1,182),(2,229),(2,97),(2,100),(2,102),(2,103),(3,72),(3,90),(3,10),(3,42),(3,106),(3,66),(4,206),(4,208),(4,102),(5,81),(5,145),(5,17)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, (1 << 63) | 1, 0xFF, 0xFF << 56, 0xFF00FF00FF00FF00]:
                    m = machine(mod, k={2: mask}, zmm={2: pack_bytes(OLD), 3: pack_bytes(SRC1), 17: pack_bytes(SRC2)})
                    m.step(dec(mod, [98,178,101,74,207,209]))
                    self.assertEqual(m.zmm[2], model(SRC2, SRC1, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC2, SRC1, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack_bytes(OLD), 3: pack_bytes(SRC1), 17: pack_bytes(SRC2)})
                    m.step(dec(mod, [98,178,101,202,207,209]))
                    self.assertEqual(m.zmm[2], model(SRC2, SRC1, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack_bytes(OLD), 0: pack_bytes(SRC1), 31: pack_bytes(SRC2B)})
                m.step(dec(mod, [98,18,125,207,207,255])); self.assertEqual(m.zmm[15], model(SRC2B, SRC1, OLD, ALL, 1))
                m = machine(mod, k={1: 0x5555555555555555}, zmm={0: pack_bytes(OLD), 15: pack_bytes(SRC1), 16: pack_bytes(SRC2)})
                m.step(dec(mod, [98,178,5,73,207,192])); self.assertEqual(m.zmm[0], model(SRC2, SRC1, OLD, 0x5555555555555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAAAAAAAAAA}, zmm={9: pack_bytes(OLD), 5: pack_bytes(SRC1), 20: pack_bytes(SRC2B)})
                m.step(dec(mod, [98,50,85,75,207,204])); self.assertEqual(m.zmm[9], model(SRC2B, SRC1, OLD, 0xAAAAAAAAAAAAAAAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack_bytes(OLD), 14: pack_bytes(SRC1), 29: pack_bytes(SRC2)})
                m.step(dec(mod, [98,18,13,205,207,197])); self.assertEqual(m.zmm[8], model(SRC2, SRC1, OLD, ALL, 1))
                # dest aliases first source (zmm3): read before write
                for mask in [ALL, 0xAAAAAAAAAAAAAAAA, 0]:
                    m = machine(mod, k={2: mask}, zmm={3: pack_bytes(SRC1), 17: pack_bytes(SRC2)})
                    m.step(dec(mod, [98,178,101,74,207,217])); self.assertEqual(m.zmm[3], model(SRC2, SRC1, SRC1, mask, 0))
    def test_anchors(self):
        # AES example 0x57 * 0x83 = 0xc1; *0 = 0; *1 = identity.
        self.assertEqual(gfmul(0x57, 0x83), 0xC1)
        self.assertEqual(gfmul(0x57, 0), 0)
        self.assertEqual(gfmul(0, 0xFF), 0)
        self.assertEqual(gfmul(0xA5, 1), 0xA5)
        self.assertEqual(gfmul(1, 0x3C), 0x3C)
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack_bytes(OLD), 3: pack_bytes(SRC1), 17: pack_bytes(SRC2)})
            m.step(dec(mod, [98,178,101,74,207,209]))
            lanes = [(m.zmm[2] >> (8 * i)) & 0xFF for i in range(64)]
            self.assertEqual(lanes[0], 0xC1)
            self.assertEqual(lanes[1], 0)
            self.assertEqual(lanes[2], SRC2[2])
            self.assertEqual(lanes[3], SRC1[3])
            m = machine(mod, k={2: 0}, zmm={2: pack_bytes(OLD), 3: pack_bytes(SRC1), 17: pack_bytes(SRC2)})
            m.step(dec(mod, [98,178,101,74,207,209])); self.assertEqual(m.zmm[2], pack_bytes(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack_bytes(OLD), 3: pack_bytes(SRC1), 17: pack_bytes(SRC2)})
            m.step(dec(mod, [98,178,101,202,207,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 63}, zmm={2: pack_bytes(OLD), 3: pack_bytes(SRC1), 17: pack_bytes(SRC2)})
            m.step(dec(mod, [98,178,101,74,207,209]))
            self.assertEqual((m.zmm[2] >> 504) & 0xFF, gfmul(SRC1[63], SRC2[63]))
            self.assertEqual(m.zmm[2] & ((1 << 504) - 1), pack_bytes(OLD) & ((1 << 504) - 1))
if __name__ == "__main__": unittest.main()
