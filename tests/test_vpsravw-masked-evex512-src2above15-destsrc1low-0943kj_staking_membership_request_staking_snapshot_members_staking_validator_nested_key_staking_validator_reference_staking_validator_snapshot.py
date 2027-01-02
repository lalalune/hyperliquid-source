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
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
D = [0xA000 + i for i in range(32)]
D2 = [0xB000 + i for i in range(32)]
S1 = [0x8000, 0x7FFF, 0xFFFF, 0x4000, 0x8001, 0x0001, 0xF000, 0x1234, 0xDEAD, 0x0080, 0xFF80, 0x5555, 0xAAAA, 0x0000, 0xFFFF, 0x0102]
S1 = S1 + list(reversed(S1))
S2 = [0, 1, 15, 16, 17, 0xFFFF, 4, 8, 16, 15, 1, 2, 1, 100, 0, 7, 3, 16, 2, 0x8000, 5, 15, 16, 1, 9, 0, 14, 16, 6, 0xFF00, 2, 11]
S1B = list(reversed(S1))
S2B = list(reversed(S2))
def model(d, s1, s2, mask, z):
    out = []
    for i in range(32):
        if mask >> i & 1:
            v, c = s1[i], s2[i]
            if c >= 16:
                out.append(0xFFFF if v >> 15 else 0)
            else:
                s = v - (1 << 16) if v >> 15 else v
                out.append((s >> c) & 0xFFFF)
        elif z: out.append(0)
        else: out.append(d[i])
    return pack(out)
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,178,229,74,17,209],2,('x',17),50),([98,178,229,202,17,209],2,('x',17),58),([98,18,253,207,17,255],15,('x',31),15),([98,178,133,73,17,192],0,('x',16),241),([98,50,213,75,17,204],9,('x',20),83),([98,18,141,205,17,197],8,('x',29),237),([98,178,245,78,17,251],7,('x',19),22),([98,178,173,76,17,221],3,('x',21),164),([98,50,205,74,17,230],12,('x',22),98),([98,178,237,73,17,201],1,('x',17),33),([98,146,189,73,17,232],5,('x',24),129),([98,50,197,79,17,208],10,('x',16),119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpsravw", ("x", a), b, 2, cc, 6))
                base = [98,178,229,74,17,209]
                bad = []
                for idx, val in [(1,242),(1,162),(1,177),(1,179),(1,176),(2,101),(2,225),(2,228),(2,230),(2,231),(3,10),(3,42),(3,106),(3,90),(3,66),(3,72),(4,127),(4,125),(4,0),(5,17),(5,81),(5,145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFFFFFF, 0xAAAAAAAA, 0x55555555, 0x80000001, 0x0000FFFF, 0xFFFF0000, 0x3C3C3C3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(D), 3: pack(S1), 17: pack(S2)})
                    m.step(dec(mod, [98,178,229,74,17,209]))
                    self.assertEqual(m.zmm[2], model(D, S1, S2, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(D, S1, S2, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(D), 3: pack(S1), 17: pack(S2)})
                    m.step(dec(mod, [98,178,229,202,17,209]))
                    self.assertEqual(m.zmm[2], model(D, S1, S2, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFFFFFFFF}, zmm={15: pack(D2), 0: pack(S1B), 31: pack(S2B)})
                m.step(dec(mod, [98,18,253,207,17,255])); self.assertEqual(m.zmm[15], model(D2, S1B, S2B, 0xFFFFFFFF, 1))
                m = machine(mod, k={1: 0x55555555}, zmm={0: pack(D), 15: pack(S1), 16: pack(S2)})
                m.step(dec(mod, [98,178,133,73,17,192])); self.assertEqual(m.zmm[0], model(D, S1, S2, 0x55555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAA}, zmm={9: pack(D2), 5: pack(S1B), 20: pack(S2B)})
                m.step(dec(mod, [98,50,213,75,17,204])); self.assertEqual(m.zmm[9], model(D2, S1B, S2B, 0xAAAAAAAA, 0))
                m = machine(mod, k={5: 0xFFFFFFFF}, zmm={8: pack(D), 14: pack(S1B), 29: pack(S2B)})
                m.step(dec(mod, [98,18,141,205,17,197])); self.assertEqual(m.zmm[8], model(D, S1B, S2B, 0xFFFFFFFF, 1))
                m = machine(mod, k={2: 0xFFFFFFFF}, zmm={3: pack(S1), 17: pack(S2)})
                m.step(dec(mod, [98,178,229,74,17,217])); self.assertEqual(m.zmm[3], model(S1, S1, S2, 0xFFFFFFFF, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFFFFFFFF}, zmm={2: pack(D), 3: pack(S1), 17: pack(S2)})
            m.step(dec(mod, [98,178,229,74,17,209]))
            lanes = [(m.zmm[2] >> (16 * i)) & 0xFFFF for i in range(32)]
            self.assertEqual(lanes[:8], [0x8000, 0x3FFF, 0xFFFF, 0x0000, 0xFFFF, 0x0000, 0xFF00, 0x0012])
            self.assertEqual(lanes, [(model(D, S1, S2, 0xFFFFFFFF, 0) >> (16 * i)) & 0xFFFF for i in range(32)])
            m = machine(mod, k={2: 0}, zmm={2: pack(D), 3: pack(S1), 17: pack(S2)})
            m.step(dec(mod, [98,178,229,74,17,209])); self.assertEqual(m.zmm[2], pack(D))
            m = machine(mod, k={2: 0}, zmm={2: pack(D), 3: pack(S1), 17: pack(S2)})
            m.step(dec(mod, [98,178,229,202,17,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0x80000000}, zmm={2: pack(D), 3: pack(S1), 17: pack(S2)})
            m.step(dec(mod, [98,178,229,74,17,209]))
            self.assertEqual(m.zmm[2] & ((1 << 496) - 1), pack(D) & ((1 << 496) - 1))
if __name__ == "__main__": unittest.main()
