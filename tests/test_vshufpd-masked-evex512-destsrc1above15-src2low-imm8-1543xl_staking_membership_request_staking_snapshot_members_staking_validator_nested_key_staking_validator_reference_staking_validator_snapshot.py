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
def model(src2, src1, old, imm8, mask, z):
    out = []
    for chunk in range(4):
        picked = [src1[2 * chunk + (imm8 >> (2 * chunk) & 1)], src2[2 * chunk + (imm8 >> (2 * chunk + 1) & 1)]]
        for half in range(2):
            lane = 2 * chunk + half
            if mask >> lane & 1: out.append(picked[half])
            elif z: out.append(0.0)
            else: out.append(old[lane])
    return pack_q(out)
ALL = (1 << 8) - 1
class MaskedReg512DestSrc1Above15Src2LowImm8(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,225,221,66,198,204,27],17,('x',4),14146),([98,225,221,194,198,204,228],17,('x',4),117066),([98,225,253,65,198,192,0],16,('x',0),257),([98,65,133,199,198,255,255],31,('x',15),131071),([98,65,149,69,198,193,106],24,('x',9),54741),([98,225,245,67,198,226,85],20,('x',2),43795),([98,193,181,196,198,211,170],18,('x',11),87452),([98,225,237,70,198,255,129],23,('x',7),66342),([98,65,205,193,198,230,60],28,('x',14),31081),([98,193,141,71,198,216,195],19,('x',8),100327),([98,97,213,194,198,211,150],26,('x',3),77146),([98,65,165,69,198,244,15],30,('x',12),8117)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vshufpd", ("x", a), b, 8, cc, 7))
                base = [98,225,221,66,198,204,27]
                bad = []
                for idx, val in [(1,161),(1,241),(1,226),(1,227),(1,229),(1,233),(2,93),(2,217),(2,220),(2,222),(2,223),(3,64),(3,82),(3,2),(3,34),(3,98),(3,74),(4,197),(4,199),(4,0),(5,140),(5,76),(5,12)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm8 in [0x00, 0xFF, 0x0A, 0x55, 0xAA, 0xE8, 0x96, 0x3C]:
                    for mask in [0, ALL, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                        m = machine(mod, k={2: mask}, zmm={17: pack_q(OLD), 20: pack_q(SRC1), 4: pack_q(SRC2)})
                        m.step(dec(mod, [98,225,221,66,198,204,imm8]))
                        self.assertEqual(m.zmm[17], model(SRC2, SRC1, OLD, imm8, mask, 0), (hex(imm8), hex(mask)))
                        self.assertEqual(m.xmm[17], model(SRC2, SRC1, OLD, imm8, mask, 0) & ((1 << 128) - 1), (hex(imm8), hex(mask)))
                        m = machine(mod, k={2: mask}, zmm={17: pack_q(OLD), 20: pack_q(SRC1), 4: pack_q(SRC2)})
                        m.step(dec(mod, [98,225,221,194,198,204,imm8]))
                        self.assertEqual(m.zmm[17], model(SRC2, SRC1, OLD, imm8, mask, 1), (hex(imm8), hex(mask)))
                m = machine(mod, k={7: ALL}, zmm={31: pack_q(OLD), 15: pack_q(SRC2B)})
                m.step(dec(mod, [98,65,133,199,198,255,255])); self.assertEqual(m.zmm[31], model(SRC2B, OLD, OLD, 0xFF, ALL, 1))
                m = machine(mod, k={1: 0x55}, zmm={16: pack_q(OLD), 0: pack_q(SRC2)})
                m.step(dec(mod, [98,225,253,65,198,192,0])); self.assertEqual(m.zmm[16], model(SRC2, OLD, OLD, 0x00, 0x55, 0))
                m = machine(mod, k={5: 0xAA}, zmm={24: pack_q(OLD), 29: pack_q(SRC1), 9: pack_q(SRC2B)})
                m.step(dec(mod, [98,65,149,69,198,193,106])); self.assertEqual(m.zmm[24], model(SRC2B, SRC1, OLD, 0x6A, 0xAA, 0))
                m = machine(mod, k={1: ALL}, zmm={28: pack_q(OLD), 22: pack_q(SRC1), 14: pack_q(SRC2)})
                m.step(dec(mod, [98,65,205,193,198,230,60])); self.assertEqual(m.zmm[28], model(SRC2, SRC1, OLD, 0x3C, ALL, 1))
                m = machine(mod, k={2: ALL}, zmm={17: pack_q(SRC1), 4: pack_q(SRC2)})
                m.step(dec(mod, [98,225,245,66,198,204,10])); self.assertEqual(m.zmm[17], model(SRC2, SRC1, SRC1, 0x0A, ALL, 0))
                m = machine(mod, k={2: 0xAA}, zmm={17: pack_q(SRC1), 4: pack_q(SRC2)})
                m.step(dec(mod, [98,225,245,66,198,204,10])); self.assertEqual(m.zmm[17], model(SRC2, SRC1, SRC1, 0x0A, 0xAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            for imm8, expected in [(0x0A, [1.5, 0.25, 4.0, 0.375, -0.5, 0.5, 3.0, -3.0]), (0x00, [1.5, 2.25, 4.0, -1.5, -0.5, 0.5, 3.0, -3.0]), (0xFF, [-2.25, 0.25, 0.125, 0.375, 1024.0, -24.0, -7.75, 0.75]), (0x55, [-2.25, 2.25, 0.125, -1.5, 1024.0, 0.5, -7.75, -3.0]), (0xAA, [1.5, 0.25, 4.0, 0.375, -0.5, -24.0, 3.0, 0.75])]:
                m = machine(mod, k={2: ALL}, zmm={17: pack_q(OLD), 20: pack_q(SRC1), 4: pack_q(SRC2)})
                m.step(dec(mod, [98,225,221,66,198,204,imm8]))
                self.assertEqual(unpack_q(m.zmm[17]), expected, hex(imm8))
            m = machine(mod, k={2: 0}, zmm={17: pack_q(OLD), 20: pack_q(SRC1), 4: pack_q(SRC2)})
            m.step(dec(mod, [98,225,221,66,198,204,10])); self.assertEqual(m.zmm[17], pack_q(OLD))
            m = machine(mod, k={2: 0}, zmm={17: pack_q(OLD), 20: pack_q(SRC1), 4: pack_q(SRC2)})
            m.step(dec(mod, [98,225,221,194,198,204,10])); self.assertEqual(m.zmm[17], 0)
            m = machine(mod, k={2: 0xAA}, zmm={17: pack_q(OLD), 20: pack_q(SRC1), 4: pack_q(SRC2)})
            m.step(dec(mod, [98,225,221,66,198,204,10]))
            self.assertEqual(unpack_q(m.zmm[17]), [OLD[0], 0.25, OLD[2], 0.375, OLD[4], 0.5, OLD[6], -3.0])
            m = machine(mod, k={2: 1 << 7}, zmm={17: pack_q(OLD), 20: pack_q(SRC1), 4: pack_q(SRC2)})
            m.step(dec(mod, [98,225,221,66,198,204,10]))
            self.assertEqual(unpack_q(m.zmm[17]), OLD[:7] + [-3.0])
if __name__ == "__main__": unittest.main()
