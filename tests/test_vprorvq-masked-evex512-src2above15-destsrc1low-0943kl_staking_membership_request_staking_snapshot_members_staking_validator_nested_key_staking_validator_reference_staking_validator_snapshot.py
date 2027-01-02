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
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out
OLD = [0xA000000000000000 + i for i in range(8)]
SRC = [0x8000000000000001, 0x0123456789ABCDEF, 0xFEDCBA9876543210, 0x0000000000000001, 0x8000000000000000, 0x5555555555555555, 0xAAAAAAAAAAAAAAAA, 0x1234567890ABCDEF]
CNT = [1, 4, 63, 64, 65, 127, 128, 255]
SRCB = [0x1111111111111111 * (i + 1) & ((1 << 64) - 1) for i in range(8)]
CNTB = [0, 8, 16, 32, 62, 33, 7, 100]
def ror(v, c):
    c &= 63
    return v if c == 0 else ((v >> c) | (v << (64 - c))) & ((1 << 64) - 1)
def model(old, src, cnt, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append(ror(src[lane], cnt[lane]))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,178,229,74,20,209],2,('x',17),50),([98,178,229,202,20,209],2,('x',17),58),([98,18,253,207,20,255],15,('x',31),15),([98,178,133,73,20,192],0,('x',16),241),([98,50,213,75,20,204],9,('x',20),83),([98,18,141,205,20,197],8,('x',29),237),([98,178,245,78,20,251],7,('x',19),22),([98,178,173,76,20,221],3,('x',21),164),([98,50,205,74,20,230],12,('x',22),98),([98,178,237,73,20,201],1,('x',17),33),([98,146,189,73,20,232],5,('x',24),129),([98,50,197,79,20,208],10,('x',16),119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vprorvq", ("x", a), b, 8, cc, 6))
                base = [98,178,229,74,20,209]
                bad = []
                for idx, val in [(1,242),(1,162),(1,177),(1,179),(1,176),(2,101),(2,228),(2,230),(2,231),(2,225),(3,72),(3,10),(3,42),(3,106),(3,90),(3,66),(4,21),(4,19),(4,0),(5,17),(5,81),(5,145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(SRC), 17: pack(CNT)})
                    m.step(dec(mod, [98,178,229,74,20,209]))
                    self.assertEqual(m.zmm[2], model(OLD, SRC, CNT, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(OLD, SRC, CNT, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(SRC), 17: pack(CNT)})
                    m.step(dec(mod, [98,178,229,202,20,209]))
                    self.assertEqual(m.zmm[2], model(OLD, SRC, CNT, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFF}, zmm={15: pack(OLD), 0: pack(SRCB), 31: pack(CNTB)})
                m.step(dec(mod, [98,18,253,207,20,255])); self.assertEqual(m.zmm[15], model(OLD, SRCB, CNTB, 0xFF, 1))
                m = machine(mod, k={1: 0x55}, zmm={0: pack(OLD), 15: pack(SRC), 16: pack(CNT)})
                m.step(dec(mod, [98,178,133,73,20,192])); self.assertEqual(m.zmm[0], model(OLD, SRC, CNT, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack(OLD), 5: pack(SRCB), 20: pack(CNTB)})
                m.step(dec(mod, [98,50,213,75,20,204])); self.assertEqual(m.zmm[9], model(OLD, SRCB, CNTB, 0xAA, 0))
                m = machine(mod, k={5: 0xFF}, zmm={8: pack(OLD), 14: pack(SRCB), 29: pack(CNTB)})
                m.step(dec(mod, [98,18,141,205,20,197])); self.assertEqual(m.zmm[8], model(OLD, SRCB, CNTB, 0xFF, 1))
                cnt_hi = [c | (0xDEAD << 16) for c in CNT]
                m = machine(mod, k={2: 0xFF}, zmm={2: pack(OLD), 3: pack(SRC), 17: pack(cnt_hi)})
                m.step(dec(mod, [98,178,229,74,20,209])); self.assertEqual(m.zmm[2], model(OLD, SRC, CNT, 0xFF, 0))
                m = machine(mod, k={2: 0xFF}, zmm={3: pack(SRC), 17: pack(CNT)})
                m.step(dec(mod, [98,178,229,74,20,217])); self.assertEqual(m.zmm[3], model(SRC, SRC, CNT, 0xFF, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFF}, zmm={2: pack(OLD), 3: pack(SRC), 17: pack(CNT)})
            m.step(dec(mod, [98,178,229,74,20,209]))
            lanes = [(m.zmm[2] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)]
            self.assertEqual(lanes[0], 0xC000000000000000)
            self.assertEqual(lanes[3], 0x0000000000000001)
            self.assertEqual(lanes[4], 0x4000000000000000)
            self.assertEqual(lanes, [ror(SRC[i], CNT[i]) for i in range(8)])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(SRC), 17: pack(CNT)})
            m.step(dec(mod, [98,178,229,74,20,209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(SRC), 17: pack(CNT)})
            m.step(dec(mod, [98,178,229,202,20,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0x80}, zmm={2: pack(OLD), 3: pack(SRC), 17: pack(CNT)})
            m.step(dec(mod, [98,178,229,74,20,209]))
            self.assertEqual((m.zmm[2] >> 448) & ((1 << 64) - 1), ror(SRC[7], CNT[7]))
            self.assertEqual(m.zmm[2] & ((1 << 448) - 1), pack(OLD) & ((1 << 448) - 1))
if __name__ == "__main__": unittest.main()
