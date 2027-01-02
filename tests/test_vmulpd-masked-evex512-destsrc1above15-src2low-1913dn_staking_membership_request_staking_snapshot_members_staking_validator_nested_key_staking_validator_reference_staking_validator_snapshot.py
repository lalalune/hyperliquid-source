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
def pack_q(vals):
    out = 0
    for i, v in enumerate(vals): out |= struct.unpack("<Q", struct.pack("<d", v))[0] << (64 * i)
    return out
def unpack_q(value):
    return list(struct.unpack("<8d", value.to_bytes(64, "little")))
SRC1 = [1.5, -2.25, 4.0, 0.125, -0.5, 1024.0, 3.0, -7.75]
SRC2 = [2.25, 0.25, -1.5, 0.375, 0.5, -24.0, -3.0, 0.75]
SRC2B = [-0.5, 8.0, 1.25, -0.125, 2.5, 16.0, 0.0, 7.0]
OLD = [100.0, -200.0, 300.5, -400.25, 500.0, -600.0, 700.0, -800.0]
def model(src2, src1, old, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append(src1[lane] * src2[lane])
        elif z: out.append(0.0)
        else: out.append(old[lane])
    return pack_q(out)
ALL = (1 << 8) - 1
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,225,213,67,89,228],20,('x',4),339),([98,225,213,195,89,228],20,('x',4),347),([98,225,253,65,89,192],16,('x',0),257),([98,65,133,199,89,255],31,('x',15),511),([98,65,149,69,89,201],25,('x',9),469),([98,193,245,194,89,214],18,('x',14),282),([98,193,165,70,89,251],23,('x',11),438),([98,97,221,68,89,218],27,('x',2),324),([98,225,189,195,89,207],17,('x',7),395),([98,65,253,65,89,240],30,('x',8),257),([98,193,157,71,89,221],19,('x',13),455),([98,97,205,66,89,229],28,('x',5),354)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vmulpd", ("x", a), b, 8, cc, 6))
                base = [98,225,213,67,89,228]
                bad = []
                for idx, val in [(1,241),(1,161),(1,226),(1,224),(1,227),(2,85),(2,212),(2,214),(2,215),(2,209),(3,64),(3,83),(3,75),(3,3),(3,35),(3,99),(4,88),(4,92),(4,87),(4,0),(5,164),(5,36),(5,100)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={3: mask}, zmm={20: pack_q(OLD), 21: pack_q(SRC1), 4: pack_q(SRC2)})
                    m.step(dec(mod, [98,225,213,67,89,228]))
                    self.assertEqual(m.zmm[20], model(SRC2, SRC1, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[20], model(SRC2, SRC1, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={3: mask}, zmm={20: pack_q(OLD), 21: pack_q(SRC1), 4: pack_q(SRC2)})
                    m.step(dec(mod, [98,225,213,195,89,228]))
                    self.assertEqual(m.zmm[20], model(SRC2, SRC1, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: pack_q(SRC1), 15: pack_q(SRC2B)})
                m.step(dec(mod, [98,65,133,199,89,255])); self.assertEqual(m.zmm[31], model(SRC2B, SRC1, OLD, ALL, 1))
                m = machine(mod, k={1: 0x55}, zmm={30: pack_q(OLD), 16: pack_q(SRC1), 8: pack_q(SRC2)})
                m.step(dec(mod, [98,65,253,65,89,240])); self.assertEqual(m.zmm[30], model(SRC2, SRC1, OLD, 0x55, 0))
                m = machine(mod, k={5: 0xAA}, zmm={25: pack_q(OLD), 29: pack_q(SRC1), 9: pack_q(SRC2B)})
                m.step(dec(mod, [98,65,149,69,89,201])); self.assertEqual(m.zmm[25], model(SRC2B, SRC1, OLD, 0xAA, 0))
                m = machine(mod, k={2: ALL}, zmm={18: pack_q(OLD), 17: pack_q(SRC1), 14: pack_q(SRC2)})
                m.step(dec(mod, [98,193,245,194,89,214])); self.assertEqual(m.zmm[18], model(SRC2, SRC1, OLD, ALL, 1))
                m = machine(mod, k={3: ALL}, zmm={21: pack_q(SRC1), 4: pack_q(SRC2)})
                m.step(dec(mod, [98,225,213,67,89,236])); self.assertEqual(m.zmm[21], model(SRC2, SRC1, SRC1, ALL, 0))
                m = machine(mod, k={3: 0xAA}, zmm={21: pack_q(SRC1), 4: pack_q(SRC2)})
                m.step(dec(mod, [98,225,213,67,89,236])); self.assertEqual(m.zmm[21], model(SRC2, SRC1, SRC1, 0xAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: ALL}, zmm={20: pack_q(OLD), 21: pack_q(SRC1), 4: pack_q(SRC2)})
            m.step(dec(mod, [98,225,213,67,89,228]))
            self.assertEqual(unpack_q(m.zmm[20]), [3.375, -0.5625, -6.0, 0.046875, -0.25, -24576.0, -9.0, -5.8125])
            m = machine(mod, k={3: 0}, zmm={20: pack_q(OLD), 21: pack_q(SRC1), 4: pack_q(SRC2)})
            m.step(dec(mod, [98,225,213,67,89,228])); self.assertEqual(m.zmm[20], pack_q(OLD))
            m = machine(mod, k={3: 0}, zmm={20: pack_q(OLD), 21: pack_q(SRC1), 4: pack_q(SRC2)})
            m.step(dec(mod, [98,225,213,195,89,228])); self.assertEqual(m.zmm[20], 0)
            m = machine(mod, k={3: 0xAA}, zmm={20: pack_q(OLD), 21: pack_q(SRC1), 4: pack_q(SRC2)})
            m.step(dec(mod, [98,225,213,67,89,228]))
            self.assertEqual(unpack_q(m.zmm[20]), [OLD[0], -0.5625, OLD[2], 0.046875, OLD[4], -24576.0, OLD[6], -5.8125])
            m = machine(mod, k={3: 1 << 7}, zmm={20: pack_q(OLD), 21: pack_q(SRC1), 4: pack_q(SRC2)})
            m.step(dec(mod, [98,225,213,67,89,228]))
            self.assertEqual(unpack_q(m.zmm[20]), OLD[:7] + [-5.8125])
if __name__ == "__main__": unittest.main()
