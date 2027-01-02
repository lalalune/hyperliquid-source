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
    for i, v in enumerate(vals): out |= struct.unpack("<Q", struct.pack("<d", v))[0] << (64 * i)
    return out
INF = float("inf"); NAN = float("nan")
SRC1 = [1.5, -2.0, 0.0, INF, NAN, -0.0, 3.25, -INF]
SRC2 = [1.5, 2.0, -1.0, INF, 1.0, 0.0, 3.5, NAN]
def model(s1, s2, writemask, imm):
    out = 0
    for lane in range(8):
        a = s1[lane]; b = s2[lane]
        unord = a != a or b != b
        bit = [a == b, a < b, a <= b, unord, a != b, not a < b, not a <= b, not unord, a == b or unord, not a >= b, not a > b, False, a != b and not unord, a >= b, a > b, True][imm & 15]
        if bit and (writemask >> lane) & 1: out |= 1 << lane
    return out
FULL = 0xFF
class MaskedReg512Src2Above15Src1LowDestK(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,177,229,75,194,209,0],2,('x',17),51),([98,177,253,73,194,200,1],1,('x',16),513),([98,145,133,79,194,255,31],7,('x',31),16119),([98,177,213,77,194,220,2],3,('x',20),1109),([98,145,141,77,194,237,8],5,('x',29),4325),([98,177,245,78,194,227,16],4,('x',19),8214),([98,177,205,74,194,246,24],6,('x',22),12386),([98,177,173,74,194,213,30],2,('x',21),15522),([98,177,197,79,194,200,7],1,('x',16),3703),([98,177,133,73,194,248,0],7,('x',16),241),([98,177,229,75,194,217,4],3,('x',17),2099)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vcmppd", ("k", a), b, 8, cc, 7))
                base = [98,177,229,75,194,209,0]
                bad = []
                for idx, val in [(1,49),(1,241),(1,161),(1,176),(1,178),(1,179),(1,181),(1,185),(2,101),(2,225),(2,228),(2,230),(2,231),(3,203),(3,11),(3,43),(3,107),(3,91),(3,67),(3,72),(4,198),(4,30),(5,145),(5,81),(5,193),(6,32),(6,255),(6,128)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in range(32):
                    for mask in [0, FULL, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                        m = machine(mod, k={2: FULL, 3: mask}, zmm={3: pack(SRC1), 17: pack(SRC2)})
                        m.step(dec(mod, [98,177,229,75,194,209,imm]))
                        self.assertEqual(m.k[2], model(SRC1, SRC2, mask, imm), (imm, hex(mask)))
                        self.assertEqual(m.k[3], mask)
                m = machine(mod, k={1: FULL}, zmm={0: pack(SRC1), 16: pack(SRC2)})
                m.step(dec(mod, [98,177,253,73,194,200,1])); self.assertEqual(m.k[1], model(SRC1, SRC2, FULL, 1))
                m = machine(mod, k={7: 0xAA}, zmm={15: pack(SRC1), 31: pack(SRC2)})
                m.step(dec(mod, [98,145,133,79,194,255,31])); self.assertEqual(m.k[7], model(SRC1, SRC2, 0xAA, 31))
                m = machine(mod, k={5: 0x55}, zmm={5: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98,177,213,77,194,220,2])); self.assertEqual(m.k[3], model(SRC1, SRC2, 0x55, 2))
                m = machine(mod, k={5: FULL}, zmm={14: pack(SRC2), 29: pack(SRC1)})
                m.step(dec(mod, [98,145,141,77,194,237,8])); self.assertEqual(m.k[5], model(SRC2, SRC1, FULL, 8))
                m = machine(mod, k={3: 0xF0}, zmm={3: pack(SRC1), 17: pack(SRC2)})
                m.step(dec(mod, [98,177,229,75,194,217,4])); self.assertEqual(m.k[3], model(SRC1, SRC2, 0xF0, 4))
                m = machine(mod, k={2: 0x0F}, zmm={10: pack(SRC1), 21: pack(SRC2)})
                m.step(dec(mod, [98,177,173,74,194,213,30])); self.assertEqual(m.k[2], model(SRC1, SRC2, 0x0F, 30))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: FULL}, zmm={3: pack([-0.0]*8), 17: pack([0.0]*8)})
            m.step(dec(mod, [98,177,229,75,194,209,0])); self.assertEqual(m.k[2], FULL)
            m = machine(mod, k={3: FULL}, zmm={3: pack([INF]*8), 17: pack([INF]*8)})
            m.step(dec(mod, [98,177,229,75,194,209,13])); self.assertEqual(m.k[2], FULL)
            m = machine(mod, k={3: FULL}, zmm={3: pack([NAN]*8), 17: pack([1.0]*8)})
            m.step(dec(mod, [98,177,229,75,194,209,3])); self.assertEqual(m.k[2], FULL)
            m = machine(mod, k={3: FULL}, zmm={3: pack([NAN]*8), 17: pack([1.0]*8)})
            m.step(dec(mod, [98,177,229,75,194,209,7])); self.assertEqual(m.k[2], 0)
            for imm, want in [(8,FULL),(12,0),(1,0),(5,FULL),(24,FULL),(28,0),(16,0),(20,FULL)]:
                m = machine(mod, k={3: FULL}, zmm={3: pack([NAN]*8), 17: pack([NAN]*8)})
                m.step(dec(mod, [98,177,229,75,194,209,imm])); self.assertEqual(m.k[2], want, imm)
            m = machine(mod, k={3: FULL}, zmm={3: pack([0.0]*8), 17: pack([0.0]*8)})
            m.step(dec(mod, [98,177,229,75,194,209,11])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={3: 0xAA}, zmm={3: pack([0.0]*8), 17: pack([1.0]*8)})
            m.step(dec(mod, [98,177,229,75,194,209,15])); self.assertEqual(m.k[2], 0xAA)
            m = machine(mod, k={2: FULL, 3: 0}, zmm={3: pack([0.0]*8), 17: pack([0.0]*8)})
            m.step(dec(mod, [98,177,229,75,194,209,15])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={2: FULL, 3: 1 << 7}, zmm={3: pack([0.0]*8), 17: pack([0.0]*8)})
            m.step(dec(mod, [98,177,229,75,194,209,15])); self.assertEqual(m.k[2], 1 << 7)
            self.assertEqual(model(SRC1, SRC2, FULL, 0), 0b00101001)
            self.assertEqual(model(SRC1, SRC2, FULL, 1), 0b01000010)
if __name__ == "__main__": unittest.main()
