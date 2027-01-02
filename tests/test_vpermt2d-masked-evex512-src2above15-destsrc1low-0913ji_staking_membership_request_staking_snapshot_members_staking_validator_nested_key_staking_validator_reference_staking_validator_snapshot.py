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
T1 = [0x1000 + i for i in range(16)]
T2 = [0x2000 + i for i in range(16)]
T1B = [0xA0000000 + i for i in range(16)]
IDX = [0, 17, 15, 16, 31, 3, 20, 5, 8, 24, 1, 30, 12, 18, 7, 23]
IDX2 = [16, 15, 18, 2, 1, 30, 4, 27, 9, 22, 0, 19, 14, 25, 6, 21]
def model(t1, idx, t2, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1:
            v = idx[lane] & 0x1F
            out.append((t2 if v & 16 else t1)[v & 15])
        elif z: out.append(0)
        else: out.append(t1[lane])
    return pack(out)
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,178,101,74,126,209],2,('x',17),50),([98,178,101,202,126,209],2,('x',17),58),([98,18,125,207,126,255],15,('x',31),15),([98,178,5,73,126,192],0,('x',16),241),([98,50,85,75,126,204],9,('x',20),83),([98,18,13,205,126,197],8,('x',29),237),([98,178,117,78,126,251],7,('x',19),22),([98,178,45,76,126,221],3,('x',21),164),([98,50,77,74,126,230],12,('x',22),98),([98,178,109,73,126,201],1,('x',17),33),([98,146,61,73,126,232],5,('x',24),129),([98,50,69,79,126,208],10,('x',16),119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermt2d", ("x", a), b, 4, cc, 6))
                base = [98,178,101,74,126,209]
                bad = []
                for idx, val in [(1,242),(1,162),(1,177),(1,179),(1,176),(2,229),(2,100),(2,102),(2,103),(2,97),(3,72),(3,10),(3,42),(3,106),(3,90),(3,66),(4,127),(4,125),(4,0),(5,17),(5,81),(5,145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFF, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x3C3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(T1), 3: pack(IDX), 17: pack(T2)})
                    m.step(dec(mod, [98,178,101,74,126,209]))
                    self.assertEqual(m.zmm[2], model(T1, IDX, T2, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(T1, IDX, T2, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(T1), 3: pack(IDX), 17: pack(T2)})
                    m.step(dec(mod, [98,178,101,202,126,209]))
                    self.assertEqual(m.zmm[2], model(T1, IDX, T2, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFFFF}, zmm={15: pack(T1B), 0: pack(IDX2), 31: pack(T2)})
                m.step(dec(mod, [98,18,125,207,126,255])); self.assertEqual(m.zmm[15], model(T1B, IDX2, T2, 0xFFFF, 1))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack(T1), 15: pack(IDX), 16: pack(T2)})
                m.step(dec(mod, [98,178,5,73,126,192])); self.assertEqual(m.zmm[0], model(T1, IDX, T2, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack(T1B), 5: pack(IDX2), 20: pack(T2)})
                m.step(dec(mod, [98,50,85,75,126,204])); self.assertEqual(m.zmm[9], model(T1B, IDX2, T2, 0xAAAA, 0))
                m = machine(mod, k={5: 0xFFFF}, zmm={8: pack(T1), 14: pack(IDX2), 29: pack(T2)})
                m.step(dec(mod, [98,18,13,205,126,197])); self.assertEqual(m.zmm[8], model(T1, IDX2, T2, 0xFFFF, 1))
                idx_hi = [v | (0xE0 << 8) | (1 << 31) for v in IDX]
                m = machine(mod, k={2: 0xFFFF}, zmm={2: pack(T1), 3: pack(idx_hi), 17: pack(T2)})
                m.step(dec(mod, [98,178,101,74,126,209])); self.assertEqual(m.zmm[2], model(T1, IDX, T2, 0xFFFF, 0))
                both = IDX[:]
                m = machine(mod, k={2: 0xFFFF}, zmm={3: pack(both), 17: pack(T2)})
                m.step(dec(mod, [98,178,101,74,126,217])); self.assertEqual(m.zmm[3], model(both, both, T2, 0xFFFF, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFFFF}, zmm={2: pack(T1), 3: pack(IDX), 17: pack(T2)})
            m.step(dec(mod, [98,178,101,74,126,209]))
            lanes = [(m.zmm[2] >> (32 * i)) & ((1 << 32) - 1) for i in range(16)]
            self.assertEqual(lanes, [0x1000, 0x2001, 0x100F, 0x2000, 0x200F, 0x1003, 0x2004, 0x1005, 0x1008, 0x2008, 0x1001, 0x200E, 0x100C, 0x2002, 0x1007, 0x2007])
            m = machine(mod, k={2: 0}, zmm={2: pack(T1), 3: pack(IDX), 17: pack(T2)})
            m.step(dec(mod, [98,178,101,74,126,209])); self.assertEqual(m.zmm[2], pack(T1))
            m = machine(mod, k={2: 0}, zmm={2: pack(T1), 3: pack(IDX), 17: pack(T2)})
            m.step(dec(mod, [98,178,101,202,126,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0x8000}, zmm={2: pack(T1), 3: pack(IDX), 17: pack(T2)})
            m.step(dec(mod, [98,178,101,74,126,209]))
            self.assertEqual((m.zmm[2] >> 480) & ((1 << 32) - 1), 0x2007)
            self.assertEqual(m.zmm[2] & ((1 << 480) - 1), pack(T1) & ((1 << 480) - 1))
if __name__ == "__main__": unittest.main()
