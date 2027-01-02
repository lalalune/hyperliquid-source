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
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out
SRC1 = [0x0F0F0F0F0F0F0F0F, 0xAAAAAAAAAAAAAAAA, 0, 0xFFFFFFFFFFFFFFFF, 0x123456789ABCDEF0, 0x8000000000000000, 0x5555555555555555, 0x00000000FFFFFFFF]
SRC2 = [0xF0F0F0F0F0F0F0F0, 0x5555555555555555, 0xDEADBEEFCAFEBABE, 0, 0x0F0F0F0F0F0F0F0F, 1, 0xAAAAAAAAAAAAAAAA, 0xFFFFFFFF00000000]
OLD = [(0xA500000000000000 + i) & 0xFFFFFFFFFFFFFFFF for i in range(8)]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append(s1[lane] | s2[lane])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
ALL = (1 << 8) - 1
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,225,221,66,235,204], 17, ('x', 4), 322), ([98,225,221,194,235,204], 17, ('x', 4), 330), ([98,225,253,65,235,192], 16, ('x', 0), 257), ([98,65,133,199,235,255], 31, ('x', 15), 511), ([98,65,149,69,235,193], 24, ('x', 9), 469), ([98,225,245,67,235,226], 20, ('x', 2), 275), ([98,193,181,196,235,211], 18, ('x', 11), 412), ([98,225,237,70,235,255], 23, ('x', 7), 294), ([98,65,205,65,235,230], 28, ('x', 14), 353), ([98,193,141,71,235,216], 19, ('x', 8), 487), ([98,97,213,194,235,211], 26, ('x', 3), 346), ([98,65,165,69,235,244], 30, ('x', 12), 437)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vporq", ("x", a), b, 64, cc, 6))
                base = [98,225,221,66,235,204]
                bad = []
                for idx, val in [(1,241),(1,161),(1,226),(1,224),(1,227),(2,93),(2,217),(2,220),(2,222),(2,223),(3,64),(3,82),(3,74),(3,34),(3,2),(3,98),(4,234),(4,0),(4,236),(5,76),(5,12),(5,140)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAA, 0x55, (1 << 7) | 1, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
                    m.step(dec(mod, [98,225,221,66,235,204]))
                    self.assertEqual(m.zmm[17], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
                    m.step(dec(mod, [98,225,221,194,235,204]))
                    self.assertEqual(m.zmm[17], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: pack(OLD), 15: pack(SRC2)})
                m.step(dec(mod, [98,65,133,199,235,255])); self.assertEqual(m.zmm[31], model(OLD, SRC2, OLD, ALL, 1))
                m = machine(mod, k={1: 0x55}, zmm={16: pack(OLD), 0: pack(SRC2)})
                m.step(dec(mod, [98,225,253,65,235,192])); self.assertEqual(m.zmm[16], model(OLD, SRC2, OLD, 0x55, 0))
                m = machine(mod, k={5: 0xAA}, zmm={24: pack(OLD), 29: pack(SRC1), 9: pack(SRC2)})
                m.step(dec(mod, [98,65,149,69,235,193])); self.assertEqual(m.zmm[24], model(SRC1, SRC2, OLD, 0xAA, 0))
                m = machine(mod, k={2: ALL}, zmm={17: pack(SRC1), 4: pack(SRC2)})
                m.step(dec(mod, [98,225,245,66,235,204])); self.assertEqual(m.zmm[17], model(SRC1, SRC2, SRC1, ALL, 0))
                m = machine(mod, k={2: 0xAA}, zmm={17: pack(SRC1), 4: pack(SRC2)})
                m.step(dec(mod, [98,225,245,66,235,204])); self.assertEqual(m.zmm[17], model(SRC1, SRC2, SRC1, 0xAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
            m.step(dec(mod, [98,225,221,66,235,204]))
            lanes = [(m.zmm[17] >> (64 * i)) & 0xFFFFFFFFFFFFFFFF for i in range(8)]
            self.assertEqual(lanes[0], 0xFFFFFFFFFFFFFFFF)
            self.assertEqual(lanes[1], 0xFFFFFFFFFFFFFFFF)
            self.assertEqual(lanes[2], 0xDEADBEEFCAFEBABE)
            self.assertEqual(lanes[3], 0xFFFFFFFFFFFFFFFF)
            self.assertEqual(lanes[5], 0x8000000000000001)
            m = machine(mod, k={2: 0}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
            m.step(dec(mod, [98,225,221,66,235,204])); self.assertEqual(m.zmm[17], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
            m.step(dec(mod, [98,225,221,194,235,204])); self.assertEqual(m.zmm[17], 0)
            m = machine(mod, k={2: 1 << 7}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
            m.step(dec(mod, [98,225,221,66,235,204]))
            self.assertEqual((m.zmm[17] >> 448) & 0xFFFFFFFFFFFFFFFF, SRC1[7] | SRC2[7])
            self.assertEqual(m.zmm[17] & ((1 << 448) - 1), pack(OLD) & ((1 << 448) - 1))
if __name__ == "__main__": unittest.main()
