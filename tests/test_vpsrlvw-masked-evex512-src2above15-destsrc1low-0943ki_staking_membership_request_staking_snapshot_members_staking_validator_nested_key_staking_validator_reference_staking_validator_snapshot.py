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
OLD = [0x1000 + i for i in range(32)]
SRC = [0x8000, 0xFFFF, 0x1234, 0xABCD, 0x0001, 0xF0F0, 0x7FFF, 0xAAAA] * 4
CNT = [0, 1, 2, 4, 8, 15, 16, 17, 31, 255, 0xFFFF, 3, 5, 7, 9, 14] * 2
SRC2 = [0xBEEF - i * 0x111 for i in range(32)]
CNT2 = [15, 0, 16, 1, 0x8000, 6, 12, 2] * 4
def model(old, src, cnt, mask, z):
    out = []
    for lane in range(32):
        if mask >> lane & 1:
            out.append(0 if cnt[lane] > 15 else (src[lane] & 0xFFFF) >> cnt[lane])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,178,229,74,16,209],2,('x',17),50),([98,178,229,202,16,209],2,('x',17),58),([98,18,253,207,16,255],15,('x',31),15),([98,178,133,73,16,192],0,('x',16),241),([98,50,213,75,16,204],9,('x',20),83),([98,18,141,205,16,197],8,('x',29),237),([98,178,245,78,16,251],7,('x',19),22),([98,178,173,76,16,221],3,('x',21),164),([98,50,205,74,16,230],12,('x',22),98),([98,178,237,73,16,201],1,('x',17),33),([98,146,189,73,16,232],5,('x',24),129),([98,50,197,79,16,208],10,('x',16),119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpsrlvw", ("x", a), b, 2, cc, 6))
                base = [98,178,229,74,16,209]
                bad = []
                for idx, val in [(1,242),(1,162),(1,177),(1,179),(1,176),(2,101),(2,225),(2,228),(2,230),(2,231),(3,72),(3,10),(3,42),(3,106),(3,90),(3,66),(4,17),(4,15),(4,0),(5,17),(5,81),(5,145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFFFFFF, 0xAAAAAAAA, 0x55555555, 0x80000001, 0x0000FFFF, 0xFFFF0000, 0x3C3C3C3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(SRC), 17: pack(CNT)})
                    m.step(dec(mod, [98,178,229,74,16,209]))
                    self.assertEqual(m.zmm[2], model(OLD, SRC, CNT, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(OLD, SRC, CNT, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(SRC), 17: pack(CNT)})
                    m.step(dec(mod, [98,178,229,202,16,209]))
                    self.assertEqual(m.zmm[2], model(OLD, SRC, CNT, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFFFFFFFF}, zmm={15: pack(OLD), 0: pack(SRC2), 31: pack(CNT2)})
                m.step(dec(mod, [98,18,253,207,16,255])); self.assertEqual(m.zmm[15], model(OLD, SRC2, CNT2, 0xFFFFFFFF, 1))
                m = machine(mod, k={1: 0x55555555}, zmm={0: pack(OLD), 15: pack(SRC), 16: pack(CNT)})
                m.step(dec(mod, [98,178,133,73,16,192])); self.assertEqual(m.zmm[0], model(OLD, SRC, CNT, 0x55555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAA}, zmm={9: pack(OLD), 5: pack(SRC2), 20: pack(CNT2)})
                m.step(dec(mod, [98,50,213,75,16,204])); self.assertEqual(m.zmm[9], model(OLD, SRC2, CNT2, 0xAAAAAAAA, 0))
                m = machine(mod, k={5: 0xFFFFFFFF}, zmm={8: pack(OLD), 14: pack(SRC2), 29: pack(CNT2)})
                m.step(dec(mod, [98,18,141,205,16,197])); self.assertEqual(m.zmm[8], model(OLD, SRC2, CNT2, 0xFFFFFFFF, 1))
                m = machine(mod, k={2: 0xFFFFFFFF}, zmm={3: pack(SRC), 17: pack(CNT)})
                m.step(dec(mod, [98,178,229,74,16,217])); self.assertEqual(m.zmm[3], model(SRC, SRC, CNT, 0xFFFFFFFF, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFFFFFFFF}, zmm={2: pack(OLD), 3: pack(SRC), 17: pack(CNT)})
            m.step(dec(mod, [98,178,229,74,16,209]))
            lanes = [(m.zmm[2] >> (16 * i)) & 0xFFFF for i in range(16)]
            self.assertEqual(lanes, [0x8000, 0x7FFF, 0x048D, 0x0ABC, 0x0000, 0x0001, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x1579, 0x0000, 0x01E1, 0x003F, 0x0002])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(SRC), 17: pack(CNT)})
            m.step(dec(mod, [98,178,229,74,16,209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(SRC), 17: pack(CNT)})
            m.step(dec(mod, [98,178,229,202,16,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0x80000000}, zmm={2: pack(OLD), 3: pack(SRC), 17: pack(CNT)})
            m.step(dec(mod, [98,178,229,74,16,209]))
            self.assertEqual((m.zmm[2] >> 496) & 0xFFFF, 2)
            self.assertEqual(m.zmm[2] & ((1 << 496) - 1), pack(OLD) & ((1 << 496) - 1))
if __name__ == "__main__": unittest.main()
