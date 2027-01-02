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
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
SRC2 = [5, -7, 9, 0x10000, 2, -1, 987654321, -6789, 65535, 0x12345678, -3, 0x80000000, 99999, 2, 4, -5]
SRC2B = [(0xDEAD0000 + i * 7) & 0xFFFFFFFF for i in range(16)]
SRC1 = [0, 1, -1, 0x10000, 0x7FFFFFFF, 0x80000000, 123456789, -12345, 65536, 0xDEADBEEF, 3, -2, 100000, 0xFFFFFFFF, 0x40000000, 17]
OLD = [(0xA5000000 + i) & 0xFFFFFFFF for i in range(16)]
def model(src2, src1, old, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append((src1[lane] & 0xFFFFFFFF) * (src2[lane] & 0xFFFFFFFF) & 0xFFFFFFFF)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
ALL = (1 << 16) - 1
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,226,93,66, 64,204], 17, ('x', 4), 322), ([98,226,93,194, 64,204], 17, ('x', 4), 330), ([98,226,125,65, 64,192], 16, ('x', 0), 257), ([98,66,5,199, 64,255], 31, ('x', 15), 511), ([98,66,21,69, 64,193], 24, ('x', 9), 469), ([98,226,117,67, 64,226], 20, ('x', 2), 275), ([98,194,53,196, 64,211], 18, ('x', 11), 412), ([98,226,109,70, 64,255], 23, ('x', 7), 294), ([98,66,77,193, 64,230], 28, ('x', 14), 361), ([98,194,13,71, 64,216], 19, ('x', 8), 487), ([98,98,85,194, 64,211], 26, ('x', 3), 346), ([98,66,37,69, 64,244], 30, ('x', 12), 437)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmulld", ("x", a), b, 64, cc, 6))
                base = [98,226,93,66, 64,204]
                bad = []
                for idx, val in [(1,242),(1,162),(1,227),(1,225),(1,224),(2,221),(2,89),(2,92),(2,94),(2,95),(3,2),(3,34),(3,98),(3,82),(3,74),(3,64),(4,54),(4,0),(4,23),(5,76),(5,12),(5,140)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, (1 << 15) | 1, 0xFF, 0xFF00, 0x0FF0]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
                    m.step(dec(mod, [98,226,93,66, 64,204]))
                    self.assertEqual(m.zmm[17], model(SRC2, SRC1, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(SRC2, SRC1, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
                    m.step(dec(mod, [98,226,93,194, 64,204]))
                    self.assertEqual(m.zmm[17], model(SRC2, SRC1, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: pack(OLD), 15: pack(SRC2)})
                m.step(dec(mod, [98,66,5,199, 64,255])); self.assertEqual(m.zmm[31], model(SRC2, OLD, OLD, ALL, 1))
                m = machine(mod, k={1: 0x5555}, zmm={16: pack(OLD), 0: pack(SRC2)})
                m.step(dec(mod, [98,226,125,65, 64,192])); self.assertEqual(m.zmm[16], model(SRC2, OLD, OLD, 0x5555, 0))
                m = machine(mod, k={5: 0xAAAA}, zmm={24: pack(OLD), 29: pack(SRC1), 9: pack(SRC2B)})
                m.step(dec(mod, [98,66,21,69, 64,193])); self.assertEqual(m.zmm[24], model(SRC2B, SRC1, OLD, 0xAAAA, 0))
                # dest aliases src1 (zmm17): src1 read before write, merging keeps old src1 dwords
                m = machine(mod, k={2: ALL}, zmm={17: pack(SRC1), 4: pack(SRC2)})
                m.step(dec(mod, [98,226,117,66, 64,204])); self.assertEqual(m.zmm[17], model(SRC2, SRC1, SRC1, ALL, 0))
                m = machine(mod, k={2: 0xAAAA}, zmm={17: pack(SRC1), 4: pack(SRC2)})
                m.step(dec(mod, [98,226,117,66, 64,204])); self.assertEqual(m.zmm[17], model(SRC2, SRC1, SRC1, 0xAAAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
            m.step(dec(mod, [98,226,93,66, 64,204]))
            lanes = [(m.zmm[17] >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
            # low32 products: 0*5, 1*-7, -1*9, 0x10000*0x10000 wraps to 0,
            # 0x7FFFFFFF*2, 0x80000000*-1, then model lanes 6-9
            self.assertEqual(lanes[:6], [0, 0xFFFFFFF9, 0xFFFFFFF7, 0, 0xFFFFFFFE, 0x80000000])
            self.assertEqual(lanes[6:10], [(SRC1[i] & 0xFFFFFFFF) * (SRC2[i] & 0xFFFFFFFF) & 0xFFFFFFFF for i in range(6, 10)])
            m = machine(mod, k={2: 0}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
            m.step(dec(mod, [98,226,93,66, 64,204])); self.assertEqual(m.zmm[17], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
            m.step(dec(mod, [98,226,93,194, 64,204])); self.assertEqual(m.zmm[17], 0)
            m = machine(mod, k={2: 1 << 15}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
            m.step(dec(mod, [98,226,93,66, 64,204]))
            self.assertEqual((m.zmm[17] >> 480) & 0xFFFFFFFF, (SRC1[15] & 0xFFFFFFFF) * (SRC2[15] & 0xFFFFFFFF) & 0xFFFFFFFF)
            self.assertEqual(m.zmm[17] & ((1 << 480) - 1), pack(OLD) & ((1 << 480) - 1))
if __name__ == "__main__": unittest.main()
