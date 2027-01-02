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
def packd(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
def packq(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out
S1 = [0xFFFFFFFF, 0xDEADBEEF, 2, 0xFFFFFFFF, 0, 123, 0x80000000, 7, 0x10000, 9, 0x12345678, 11, 5, 13, 0xFFFFFFFE, 15]
S2 = [0xFFFFFFFF, 0x11111111, 3, 0x22222222, 0xFFFFFFFF, 5, 2, 7, 0x10000, 9, 0x10, 11, 0, 13, 2, 15]
S2B = [10, 99, 20, 98, 30, 97, 40, 96, 50, 95, 60, 94, 70, 93, 80, 92]
OLD = [(0xA500000000000000 + i) & 0xFFFFFFFFFFFFFFFF for i in range(8)]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append(s1[2 * lane] * s2[2 * lane])
        elif z: out.append(0)
        else: out.append(old[lane])
    return packq(out)
ALL = (1 << 8) - 1
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,225,221,66,244,204], 17, ('x', 4), 322), ([98,225,221,194,244,204], 17, ('x', 4), 330), ([98,225,253,65,244,192], 16, ('x', 0), 257), ([98,65,133,199,244,255], 31, ('x', 15), 511), ([98,65,149,69,244,193], 24, ('x', 9), 469), ([98,225,245,67,244,226], 20, ('x', 2), 275), ([98,193,181,196,244,211], 18, ('x', 11), 412), ([98,225,237,70,244,255], 23, ('x', 7), 294), ([98,65,205,193,244,230], 28, ('x', 14), 361), ([98,193,141,71,244,216], 19, ('x', 8), 487), ([98,97,213,194,244,211], 26, ('x', 3), 346), ([98,65,165,69,244,244], 30, ('x', 12), 437)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmuludq", ("x", a), b, 64, cc, 6))
                base = [98,225,221,66,244,204]
                bad = []
                for idx, val in [(1,241),(1,161),(1,226),(1,224),(1,233),(2,93),(2,222),(2,220),(2,217),(3,64),(3,82),(3,74),(3,2),(3,34),(3,98),(4,245),(4,22),(4,0),(5,76),(5,12),(5,140)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={2: mask}, zmm={17: packq(OLD), 20: packd(S1), 4: packd(S2)})
                    m.step(dec(mod, [98,225,221,66,244,204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: packq(OLD), 20: packd(S1), 4: packd(S2)})
                    m.step(dec(mod, [98,225,221,194,244,204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: packq(OLD), 15: packd(S2)})
                m.step(dec(mod, [98,65,133,199,244,255])); self.assertEqual(m.zmm[31], model([OLD[i // 2] >> (32 * (i % 2)) & 0xFFFFFFFF for i in range(16)], S2, OLD, ALL, 1))
                m = machine(mod, k={1: 0x55}, zmm={16: packq(OLD), 0: packd(S2)})
                m.step(dec(mod, [98,225,253,65,244,192])); self.assertEqual(m.zmm[16], model([OLD[i // 2] >> (32 * (i % 2)) & 0xFFFFFFFF for i in range(16)], S2, OLD, 0x55, 0))
                m = machine(mod, k={5: 0xAA}, zmm={24: packq(OLD), 29: packd(S1), 9: packd(S2B)})
                m.step(dec(mod, [98,65,149,69,244,193])); self.assertEqual(m.zmm[24], model(S1, S2B, OLD, 0xAA, 0))
                # dest aliases src1 (zmm17): src1 read before write, merging keeps old qwords
                m = machine(mod, k={2: ALL}, zmm={17: packd(S1), 4: packd(S2)})
                m.step(dec(mod, [98,225,245,66,244,204])); self.assertEqual(m.zmm[17], model(S1, S2, [packd(S1) >> (64 * i) & 0xFFFFFFFFFFFFFFFF for i in range(8)], ALL, 0))
                m = machine(mod, k={2: 0xAA}, zmm={17: packd(S1), 4: packd(S2)})
                m.step(dec(mod, [98,225,245,66,244,204])); self.assertEqual(m.zmm[17], model(S1, S2, [packd(S1) >> (64 * i) & 0xFFFFFFFFFFFFFFFF for i in range(8)], 0xAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={17: packq(OLD), 20: packd(S1), 4: packd(S2)})
            m.step(dec(mod, [98,225,221,66,244,204]))
            lanes = [(m.zmm[17] >> (64 * i)) & 0xFFFFFFFFFFFFFFFF for i in range(8)]
            # even dwords only: FFFFFFFF^2, 2*3, 0*FFFFFFFF, 80000000*2, 10000*10000, 12345678*10, 5*0, FFFFFFFE*2
            self.assertEqual(lanes, [0xFFFFFFFE00000001, 6, 0, 0x100000000, 0x100000000, 0x123456780, 0, 0x1FFFFFFFC])
            m = machine(mod, k={2: 0}, zmm={17: packq(OLD), 20: packd(S1), 4: packd(S2)})
            m.step(dec(mod, [98,225,221,66,244,204])); self.assertEqual(m.zmm[17], packq(OLD))
            m = machine(mod, k={2: 0}, zmm={17: packq(OLD), 20: packd(S1), 4: packd(S2)})
            m.step(dec(mod, [98,225,221,194,244,204])); self.assertEqual(m.zmm[17], 0)
            m = machine(mod, k={2: 1 << 7}, zmm={17: packq(OLD), 20: packd(S1), 4: packd(S2)})
            m.step(dec(mod, [98,225,221,66,244,204]))
            self.assertEqual((m.zmm[17] >> 448) & 0xFFFFFFFFFFFFFFFF, 0x1FFFFFFFC)
            self.assertEqual(m.zmm[17] & ((1 << 448) - 1), packq(OLD) & ((1 << 448) - 1))
if __name__ == "__main__": unittest.main()
