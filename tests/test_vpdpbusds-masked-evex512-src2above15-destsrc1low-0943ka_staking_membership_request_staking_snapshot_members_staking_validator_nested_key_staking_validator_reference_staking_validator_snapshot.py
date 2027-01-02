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
    for i, v in enumerate(vals): out |= (v & ((1 << 32) - 1)) << (32 * i)
    return out
def packb(quads):
    out = 0
    for lane, q in enumerate(quads):
        for j, b in enumerate(q): out |= (b & 0xFF) << (32 * lane + 8 * j)
    return out
DEST = [10, 1, -1, 2147483647, -2147483648, 2147483640, -2147483640, 1000000, -1000000, 123456789, -987654321, 2147483647, -2147483648, 42, -42, 2147483000]
DEST2 = [-2147483000, 0, 2147483647, -2147483648, 7, -7, 2147483646, -2147483647, 999, -999, 0, 2147483647, -2147483648, 5, -5, 12345]
S1 = [[1,2,3,4],[255,255,255,255],[0,0,0,0],[255,255,255,255],[255,255,255,255],[255,0,0,0],[255,0,0,0],[10,20,30,40],[200,100,50,25],[1,0,0,0],[0,1,0,0],[255,255,255,255],[255,255,255,255],[3,3,3,3],[128,64,32,16],[255,255,255,255]]
S2 = [[5,-6,7,-8],[127,127,127,127],[-128,-128,-128,-128],[1,1,1,1],[-1,-1,-1,-1],[127,0,0,0],[-128,0,0,0],[-1,2,-3,4],[127,-128,64,-64],[-128,0,0,0],[127,0,0,0],[-128,-128,-128,-128],[127,127,127,127],[10,-10,10,-10],[-128,127,-128,127],[2,2,2,2]]
S1B = [[255,255,255,255],[1,1,1,1],[255,0,0,0],[255,0,0,0],[9,8,7,6],[255,255,255,255],[1,0,0,0],[1,0,0,0],[0,0,0,0],[255,255,255,255],[17,34,51,68],[-1 & 255,0,0,0],[1,0,0,0],[100,100,100,100],[100,100,100,100],[2,4,6,8]]
S2B = [[-2,-2,-2,-2],[-128,127,-128,127],[1,0,0,0],[-1,0,0,0],[1,-1,1,-1],[127,127,127,127],[1,0,0,0],[-1,0,0,0],[127,127,127,127],[-128,-128,-128,-128],[3,-3,3,-3],[127,0,0,0],[-128,0,0,0],[127,127,127,127],[-128,-128,-128,-128],[-5,5,-5,5]]
def model(dest, s1, s2, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1:
            acc = dest[lane] + sum(a * b for a, b in zip(s1[lane], s2[lane]))
            out.append(max(-2147483648, min(2147483647, acc)))
        elif z: out.append(0)
        else: out.append(dest[lane])
    return pack(out)
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,178,101,74,81,209],2,('x',17),50),([98,178,101,202,81,209],2,('x',17),58),([98,18,125,207,81,255],15,('x',31),15),([98,178,5,73,81,192],0,('x',16),241),([98,50,85,75,81,204],9,('x',20),83),([98,18,13,205,81,197],8,('x',29),237),([98,178,117,78,81,251],7,('x',19),22),([98,178,45,76,81,221],3,('x',21),164),([98,50,77,74,81,230],12,('x',22),98),([98,178,109,73,81,201],1,('x',17),33),([98,146,61,73,81,232],5,('x',24),129),([98,50,69,79,81,208],10,('x',16),119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpdpbusds", ("x", a), b, 4, cc, 6))
                base = [98,178,101,74,81,209]
                bad = []
                for idx, val in [(1,242),(1,162),(1,177),(1,179),(1,176),(2,229),(2,100),(2,102),(2,103),(2,97),(3,72),(3,10),(3,42),(3,106),(3,90),(3,66),(4,126),(4,80),(4,0),(5,17),(5,81),(5,145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFF, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x3C3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(DEST), 3: packb(S1), 17: packb(S2)})
                    m.step(dec(mod, [98,178,101,74,81,209]))
                    self.assertEqual(m.zmm[2], model(DEST, S1, S2, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(DEST, S1, S2, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(DEST), 3: packb(S1), 17: packb(S2)})
                    m.step(dec(mod, [98,178,101,202,81,209]))
                    self.assertEqual(m.zmm[2], model(DEST, S1, S2, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFFFF}, zmm={15: pack(DEST2), 0: packb(S1B), 31: packb(S2B)})
                m.step(dec(mod, [98,18,125,207,81,255])); self.assertEqual(m.zmm[15], model(DEST2, S1B, S2B, 0xFFFF, 1))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack(DEST), 15: packb(S1), 16: packb(S2)})
                m.step(dec(mod, [98,178,5,73,81,192])); self.assertEqual(m.zmm[0], model(DEST, S1, S2, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack(DEST2), 5: packb(S1B), 20: packb(S2B)})
                m.step(dec(mod, [98,50,85,75,81,204])); self.assertEqual(m.zmm[9], model(DEST2, S1B, S2B, 0xAAAA, 0))
                m = machine(mod, k={5: 0xFFFF}, zmm={8: pack(DEST), 14: packb(S1B), 29: packb(S2B)})
                m.step(dec(mod, [98,18,13,205,81,197])); self.assertEqual(m.zmm[8], model(DEST, S1B, S2B, 0xFFFF, 1))
                both = pack(DEST)
                s1_alias = [[(both >> (32 * lane + 8 * j)) & 0xFF for j in range(4)] for lane in range(16)]
                m = machine(mod, k={2: 0xFFFF}, zmm={3: both, 17: packb(S2)})
                m.step(dec(mod, [98,178,101,74,81,217])); self.assertEqual(m.zmm[3], model(DEST, s1_alias, S2, 0xFFFF, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFFFF}, zmm={2: pack(DEST), 3: packb(S1), 17: packb(S2)})
            m.step(dec(mod, [98,178,101,74,81,209]))
            lanes = [(m.zmm[2] >> (32 * i)) & ((1 << 32) - 1) for i in range(16)]
            self.assertEqual(lanes[0], (-8) & ((1 << 32) - 1))
            self.assertEqual(lanes[3], 0x7FFFFFFF)
            self.assertEqual(lanes[4], 0x80000000)
            self.assertEqual(lanes[5], 0x7FFFFFFF)
            self.assertEqual(lanes[6], 0x80000000)
            self.assertEqual(lanes[11], (2147483647 - 130560) & ((1 << 32) - 1))
            self.assertEqual(lanes[12], (-2147483648 + 129540) & ((1 << 32) - 1))
            m = machine(mod, k={2: 0}, zmm={2: pack(DEST), 3: packb(S1), 17: packb(S2)})
            m.step(dec(mod, [98,178,101,74,81,209])); self.assertEqual(m.zmm[2], pack(DEST))
            m = machine(mod, k={2: 0}, zmm={2: pack(DEST), 3: packb(S1), 17: packb(S2)})
            m.step(dec(mod, [98,178,101,202,81,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0x8000}, zmm={2: pack(DEST), 3: packb(S1), 17: packb(S2)})
            m.step(dec(mod, [98,178,101,74,81,209]))
            self.assertEqual((m.zmm[2] >> 480) & ((1 << 32) - 1), 0x7FFFFFFF)
            self.assertEqual(m.zmm[2] & ((1 << 480) - 1), pack(DEST) & ((1 << 480) - 1))
if __name__ == "__main__": unittest.main()
