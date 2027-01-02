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
SRC2 = [5, -7, 9, 256, 2, -1, 12345, -6789, 65535, 4660, -3, 32768, 9999, 2, 4, -5, 7, -11, 100, 255, -256, 32767, -32768, 0, 1, -1, 42, -42, 1000, -1000, 3, 17]
SRC2B = [56832, 56839, 56846, 56853, 56860, 56867, 56874, 56881, 56888, 56895, 56902, 56909, 56916, 56923, 56930, 56937, 56944, 56951, 56958, 56965, 56972, 56979, 56986, 56993, 57000, 57007, 57014, 57021, 57028, 57035, 57042, 57049]
SRC1 = [0, 1, -1, 256, 32767, -32768, 12345, -12345, 512, 48879, 3, -2, 10000, 65535, 16384, 17, -9, 8, 123, -321, 255, 256, -255, 999, 32767, 32768, 5, -5, 111, -111, 2, 31]
OLD = [42240, 42241, 42242, 42243, 42244, 42245, 42246, 42247, 42248, 42249, 42250, 42251, 42252, 42253, 42254, 42255, 42256, 42257, 42258, 42259, 42260, 42261, 42262, 42263, 42264, 42265, 42266, 42267, 42268, 42269, 42270, 42271]
def model(src2, src1, old, mask, z):
    out = []
    for lane in range(32):
        if mask >> lane & 1: out.append((src1[lane] & 0xFFFF) * (src2[lane] & 0xFFFF) & 0xFFFF)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
ALL = (1 << 32) - 1
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,225,93,66, 213,204], 17, ('x', 4), 322), ([98,225,93,194, 213,204], 17, ('x', 4), 330), ([98,225,125,65, 213,192], 16, ('x', 0), 257), ([98,65,5,199, 213,255], 31, ('x', 15), 511), ([98,65,21,69, 213,193], 24, ('x', 9), 469), ([98,225,117,67, 213,226], 20, ('x', 2), 275), ([98,193,53,196, 213,211], 18, ('x', 11), 412), ([98,225,109,70, 213,255], 23, ('x', 7), 294), ([98,65,77,193, 213,230], 28, ('x', 14), 361), ([98,193,13,71, 213,216], 19, ('x', 8), 487), ([98,97,85,194, 213,211], 26, ('x', 3), 346), ([98,65,37,69, 213,244], 30, ('x', 12), 437)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmullw", ("x", a), b, 64, cc, 6))
                base = [98,225,93,66, 213,204]
                bad = []
                for idx, val in [(1,241),(1,161),(1,226),(1,227),(1,224),(2,221),(2,89),(2,92),(2,94),(2,95),(3,2),(3,34),(3,98),(3,82),(3,74),(3,64),(4,212),(4,214),(4,229),(5,76),(5,12),(5,140)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAAAAAA, 0x55555555, (1 << 31) | 1, 0xFFFF, 0xFFFF0000, 0x0FF00FF0]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
                    m.step(dec(mod, [98,225,93,66, 213,204]))
                    self.assertEqual(m.zmm[17], model(SRC2, SRC1, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(SRC2, SRC1, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
                    m.step(dec(mod, [98,225,93,194, 213,204]))
                    self.assertEqual(m.zmm[17], model(SRC2, SRC1, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: pack(OLD), 15: pack(SRC2)})
                m.step(dec(mod, [98,65,5,199, 213,255])); self.assertEqual(m.zmm[31], model(SRC2, OLD, OLD, ALL, 1))
                m = machine(mod, k={1: 0x55555555}, zmm={16: pack(OLD), 0: pack(SRC2)})
                m.step(dec(mod, [98,225,125,65, 213,192])); self.assertEqual(m.zmm[16], model(SRC2, OLD, OLD, 0x55555555, 0))
                m = machine(mod, k={5: 0xAAAAAAAA}, zmm={24: pack(OLD), 29: pack(SRC1), 9: pack(SRC2B)})
                m.step(dec(mod, [98,65,21,69, 213,193])); self.assertEqual(m.zmm[24], model(SRC2B, SRC1, OLD, 0xAAAAAAAA, 0))
                # dest aliases src1 (zmm17): src1 read before write, merging keeps old src1 words
                m = machine(mod, k={2: ALL}, zmm={17: pack(SRC1), 4: pack(SRC2)})
                m.step(dec(mod, [98,225,117,66, 213,204])); self.assertEqual(m.zmm[17], model(SRC2, SRC1, SRC1, ALL, 0))
                m = machine(mod, k={2: 0xAAAAAAAA}, zmm={17: pack(SRC1), 4: pack(SRC2)})
                m.step(dec(mod, [98,225,117,66, 213,204])); self.assertEqual(m.zmm[17], model(SRC2, SRC1, SRC1, 0xAAAAAAAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
            m.step(dec(mod, [98,225,93,66, 213,204]))
            lanes = [(m.zmm[17] >> (16 * i)) & 0xFFFF for i in range(32)]
            # low16 products: 0*5, 1*-7, -1*9, 256*256 wraps to 0,
            # 32767*2, -32768*-1, then model lanes 6-9
            self.assertEqual(lanes[:6], [0, 0xFFF9, 0xFFF7, 0, 0xFFFE, 0x8000])
            self.assertEqual(lanes[6:10], [(SRC1[i] & 0xFFFF) * (SRC2[i] & 0xFFFF) & 0xFFFF for i in range(6, 10)])
            m = machine(mod, k={2: 0}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
            m.step(dec(mod, [98,225,93,66, 213,204])); self.assertEqual(m.zmm[17], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
            m.step(dec(mod, [98,225,93,194, 213,204])); self.assertEqual(m.zmm[17], 0)
            m = machine(mod, k={2: 1 << 31}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
            m.step(dec(mod, [98,225,93,66, 213,204]))
            self.assertEqual((m.zmm[17] >> 496) & 0xFFFF, (SRC1[31] & 0xFFFF) * (SRC2[31] & 0xFFFF) & 0xFFFF)
            self.assertEqual(m.zmm[17] & ((1 << 496) - 1), pack(OLD) & ((1 << 496) - 1))
if __name__ == "__main__": unittest.main()
