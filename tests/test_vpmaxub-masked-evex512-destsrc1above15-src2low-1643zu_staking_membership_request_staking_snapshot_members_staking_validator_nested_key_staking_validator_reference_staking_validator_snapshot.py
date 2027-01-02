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
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out
SRC2 = [5, 0, 10, 199, 128, 127, 255, 34] + [(i * 91 + 7) & 0xFF for i in range(8, 64)]
SRC2B = [(0xDE + i * 7) & 0xFF for i in range(64)]
SRC1 = [0, 255, 10, 200, 127, 128, 64, 33] + [(i * 37 + 11) & 0xFF for i in range(8, 64)]
OLD = [(0xA5 + i) & 0xFF for i in range(64)]
def model(src2, src1, old, mask, z):
    out = []
    for lane in range(64):
        if mask >> lane & 1: out.append(max(src1[lane] & 0xFF, src2[lane] & 0xFF))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
ALL = (1 << 64) - 1
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,225,93,66, 222,204], 17, ('x', 4), 322), ([98,225,93,194, 222,204], 17, ('x', 4), 330), ([98,225,125,65, 222,192], 16, ('x', 0), 257), ([98,65,5,199, 222,255], 31, ('x', 15), 511), ([98,65,21,69, 222,193], 24, ('x', 9), 469), ([98,225,117,67, 222,226], 20, ('x', 2), 275), ([98,193,53,196, 222,211], 18, ('x', 11), 412), ([98,225,109,70, 222,255], 23, ('x', 7), 294), ([98,65,77,193, 222,230], 28, ('x', 14), 361), ([98,193,13,71, 222,216], 19, ('x', 8), 487), ([98,97,85,194, 222,211], 26, ('x', 3), 346), ([98,65,37,69, 222,244], 30, ('x', 12), 437)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmaxub", ("x", a), b, 64, cc, 6))
                base = [98,225,93,66, 222,204]
                bad = []
                for idx, val in [(1,241),(1,161),(1,227),(1,226),(1,224),(2,221),(2,89),(2,92),(2,94),(2,95),(3,2),(3,34),(3,98),(3,82),(3,74),(3,64),(4,54),(4,0),(4,64),(5,76),(5,12),(5,140)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, (1 << 63) | 1, 0xFF, 0xFF00FF00FF00FF00, 0x0FF00FF00FF00FF0]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
                    m.step(dec(mod, [98,225,93,66, 222,204]))
                    self.assertEqual(m.zmm[17], model(SRC2, SRC1, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(SRC2, SRC1, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
                    m.step(dec(mod, [98,225,93,194, 222,204]))
                    self.assertEqual(m.zmm[17], model(SRC2, SRC1, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: pack(OLD), 15: pack(SRC2)})
                m.step(dec(mod, [98,65,5,199, 222,255])); self.assertEqual(m.zmm[31], model(SRC2, OLD, OLD, ALL, 1))
                m = machine(mod, k={1: 0x5555555555555555}, zmm={16: pack(OLD), 0: pack(SRC2)})
                m.step(dec(mod, [98,225,125,65, 222,192])); self.assertEqual(m.zmm[16], model(SRC2, OLD, OLD, 0x5555555555555555, 0))
                m = machine(mod, k={5: 0xAAAAAAAAAAAAAAAA}, zmm={24: pack(OLD), 29: pack(SRC1), 9: pack(SRC2B)})
                m.step(dec(mod, [98,65,21,69, 222,193])); self.assertEqual(m.zmm[24], model(SRC2B, SRC1, OLD, 0xAAAAAAAAAAAAAAAA, 0))
                # dest aliases src1 (zmm17): src1 read before write, merging keeps old src1 bytes
                m = machine(mod, k={2: ALL}, zmm={17: pack(SRC1), 4: pack(SRC2)})
                m.step(dec(mod, [98,225,117,66, 222,204])); self.assertEqual(m.zmm[17], model(SRC2, SRC1, SRC1, ALL, 0))
                m = machine(mod, k={2: 0xAAAAAAAAAAAAAAAA}, zmm={17: pack(SRC1), 4: pack(SRC2)})
                m.step(dec(mod, [98,225,117,66, 222,204])); self.assertEqual(m.zmm[17], model(SRC2, SRC1, SRC1, 0xAAAAAAAAAAAAAAAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
            m.step(dec(mod, [98,225,93,66, 222,204]))
            lanes = [(m.zmm[17] >> (8 * i)) & 0xFF for i in range(64)]
            # unsigned byte max anchors: max(0,5), max(255,0), equal 10,
            # max(200,199), max(127,128), max(128,127), max(64,255), max(33,34)
            self.assertEqual(lanes[:8], [5, 255, 10, 200, 128, 128, 255, 34])
            self.assertEqual(lanes[8:16], [max(SRC1[i], SRC2[i]) for i in range(8, 16)])
            m = machine(mod, k={2: 0}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
            m.step(dec(mod, [98,225,93,66, 222,204])); self.assertEqual(m.zmm[17], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
            m.step(dec(mod, [98,225,93,194, 222,204])); self.assertEqual(m.zmm[17], 0)
            m = machine(mod, k={2: 1 << 63}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
            m.step(dec(mod, [98,225,93,66, 222,204]))
            self.assertEqual((m.zmm[17] >> 504) & 0xFF, max(SRC1[63], SRC2[63]))
            self.assertEqual(m.zmm[17] & ((1 << 504) - 1), pack(OLD) & ((1 << 504) - 1))
if __name__ == "__main__": unittest.main()
