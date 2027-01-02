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
def pack_d(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
def unpack_d(value):
    return [(value >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
SRC1 = [0xA0 + i for i in range(16)]
SRC2 = [0xB0 + i for i in range(16)]
SRC2B = [0xC0 + i for i in range(16)]
IDX = [0, 17, 31, 16, 0xFFFFFFF3, 15, 32, 63, 1, 30, 0x12345678, 8, 24, 7, 20, 2]
def model(src2, src1, old, mask, z):
    table = list(src1) + list(src2)
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append(table[old[lane] & 31])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack_d(out)
ALL = 0xFFFF
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,226,109,66,118,203],17,3,290),([98,226,109,194,118,203],17,3,298),([98,66,5,199,118,255],31,15,511),([98,226,125,65,118,192],16,0,257),([98,226,85,67,118,229],20,5,339),([98,66,21,197,118,192],24,8,477),([98,194,117,70,118,219],19,11,278),([98,194,45,68,118,237],21,13,420),([98,226,77,66,118,246],22,6,354),([98,226,109,65,118,201],17,1,289),([98,194,61,69,118,232],21,8,389),([98,98,69,71,118,208],26,0,375)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermi2d", ("x", a), ("x", b), 4, cc, 6))
                base = [98,226,109,66,118,203]
                bad = []
                for idx, val in [(1,242),(1,162),(1,227),(1,225),(1,230),(2,237),(2,105),(2,108),(2,110),(3,2),(3,34),(3,98),(3,64),(3,82),(3,74),(4,119),(4,117),(4,0),(5,139),(5,75),(5,11)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x3C3C]:
                    m = machine(mod, k={2: mask}, zmm={17: pack_d(IDX), 18: pack_d(SRC1), 3: pack_d(SRC2)})
                    m.step(dec(mod, [98,226,109,66,118,203]))
                    self.assertEqual(m.zmm[17], model(SRC2, SRC1, IDX, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(SRC2, SRC1, IDX, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack_d(IDX), 18: pack_d(SRC1), 3: pack_d(SRC2)})
                    m.step(dec(mod, [98,226,109,194,118,203]))
                    self.assertEqual(m.zmm[17], model(SRC2, SRC1, IDX, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: pack_d(IDX), 15: pack_d(SRC2B)})
                m.step(dec(mod, [98,66,5,199,118,255])); self.assertEqual(m.zmm[31], model(SRC2B, IDX, IDX, ALL, 1))
                m = machine(mod, k={1: 0x5555}, zmm={16: pack_d(IDX), 0: pack_d(SRC2)})
                m.step(dec(mod, [98,226,125,65,118,192])); self.assertEqual(m.zmm[16], model(SRC2, IDX, IDX, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={20: pack_d(IDX), 21: pack_d(SRC1), 5: pack_d(SRC2B)})
                m.step(dec(mod, [98,226,85,67,118,229])); self.assertEqual(m.zmm[20], model(SRC2B, SRC1, IDX, 0xAAAA, 0))
                m = machine(mod, k={5: ALL}, zmm={24: pack_d(IDX), 29: pack_d(SRC1), 8: pack_d(SRC2)})
                m.step(dec(mod, [98,66,21,197,118,192])); self.assertEqual(m.zmm[24], model(SRC2, SRC1, IDX, ALL, 1))
                m = machine(mod, k={2: ALL}, zmm={18: pack_d(IDX), 3: pack_d(SRC2)})
                m.step(dec(mod, [98,226,109,66,118,211])); self.assertEqual(m.zmm[18], model(SRC2, IDX, IDX, ALL, 0))
                m = machine(mod, k={2: 0xAAAA}, zmm={18: pack_d(IDX), 3: pack_d(SRC2)})
                m.step(dec(mod, [98,226,109,66,118,211])); self.assertEqual(m.zmm[18], model(SRC2, IDX, IDX, 0xAAAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={17: pack_d(IDX), 18: pack_d(SRC1), 3: pack_d(SRC2)})
            m.step(dec(mod, [98,226,109,66,118,203]))
            self.assertEqual(unpack_d(m.zmm[17]), [0xA0,0xB1,0xBF,0xB0,0xB3,0xAF,0xA0,0xBF,0xA1,0xBE,0xB8,0xA8,0xB8,0xA7,0xB4,0xA2])
            m = machine(mod, k={2: 0}, zmm={17: pack_d(IDX), 18: pack_d(SRC1), 3: pack_d(SRC2)})
            m.step(dec(mod, [98,226,109,66,118,203])); self.assertEqual(m.zmm[17], pack_d(IDX))
            m = machine(mod, k={2: 0}, zmm={17: pack_d(IDX), 18: pack_d(SRC1), 3: pack_d(SRC2)})
            m.step(dec(mod, [98,226,109,194,118,203])); self.assertEqual(m.zmm[17], 0)
            m = machine(mod, k={2: 1 << 15}, zmm={17: pack_d(IDX), 18: pack_d(SRC1), 3: pack_d(SRC2)})
            m.step(dec(mod, [98,226,109,66,118,203]))
            self.assertEqual(unpack_d(m.zmm[17]), IDX[:15] + [0xA2])
if __name__ == "__main__": unittest.main()
