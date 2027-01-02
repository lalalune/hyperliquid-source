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
def pack_dwords(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
A = [0xA0000000 + i for i in range(16)]
OLD = [0xD0000000 + i for i in range(16)]
B = [0xB0000000 + i for i in range(16)]
IDX = [0, 15, 16, 31, 1, 17, 30, 14, 32, 48, 0xFFFFFFE5, 0x1234561F, 8, 24, 7, 23]
IDX2 = [31, 0, 17, 2, 46, 33, 12, 28, 5, 21, 63, 40, 9, 25, 15, 16]
def model(src2, src1, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1:
            out.append(src2[lane] & 0xFFFFFFFF)
        elif z: out.append(0)
        else: out.append(src1[lane] & 0xFFFFFFFF)
    return pack_dwords(out)
ALL = (1 << 16) - 1
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,226,109,66,100,203], 17, ('x',3), 290), ([98,226,109,194,100,203], 17, ('x',3), 298), ([98,66,125,199,100,255], 31, ('x',15), 271), ([98,226,5,65,100,192], 16, ('x',0), 497), ([98,66,53,67,100,192], 24, ('x',8), 403), ([98,66,13,197,100,206], 25, ('x',14), 493), ([98,226,117,70,100,250], 23, ('x',2), 278), ([98,226,45,68,100,221], 19, ('x',5), 420), ([98,98,77,66,100,230], 28, ('x',6), 354), ([98,226,93,65,100,201], 17, ('x',1), 321), ([98,194,61,65,100,233], 21, ('x',9), 385), ([98,98,69,71,100,215], 26, ('x',7), 375)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpblendmd", ("x", a), b, 4, cc, 6))
                base = [98,226,109,66,100,203]
                bad = []
                for idx, val in [(1,242),(1,162),(1,227),(1,224),(2,237),(2,105),(2,108),(2,110),(2,111),(3,34),(3,2),(3,98),(3,82),(3,74),(3,64),(4,101),(4,40),(5,139),(5,75),(5,11)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, (1 << 15) | 1, 0xFF, 0xFF00, 0x0FF0]:
                    m = machine(mod, k={2: mask}, zmm={17: pack_dwords(OLD), 18: pack_dwords(A), 3: pack_dwords(B)})
                    m.step(dec(mod, [98,226,109,66,100,203]))
                    self.assertEqual(m.zmm[17], model(B, A, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(B, A, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack_dwords(OLD), 18: pack_dwords(A), 3: pack_dwords(B)})
                    m.step(dec(mod, [98,226,109,194,100,203]))
                    self.assertEqual(m.zmm[17], model(B, A, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: pack_dwords(OLD), 16: pack_dwords(A), 15: pack_dwords(B)})
                m.step(dec(mod, [98,66,125,199,100,255])); self.assertEqual(m.zmm[31], model(B, A, ALL, 1))
                m = machine(mod, k={1: 0x5555}, zmm={16: pack_dwords(OLD), 31: pack_dwords(A), 0: pack_dwords(B)})
                m.step(dec(mod, [98,226,5,65,100,192])); self.assertEqual(m.zmm[16], model(B, A, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={24: pack_dwords(OLD), 25: pack_dwords(A), 8: pack_dwords(B)})
                m.step(dec(mod, [98,66,53,67,100,192])); self.assertEqual(m.zmm[24], model(B, A, 0xAAAA, 0))
                m = machine(mod, k={5: ALL}, zmm={25: pack_dwords(OLD), 30: pack_dwords(A), 14: pack_dwords(B)})
                m.step(dec(mod, [98,66,13,197,100,206])); self.assertEqual(m.zmm[25], model(B, A, ALL, 1))
                # dest aliases first source (zmm18): src1 read before write; dest18/src1 18/src2 3/k2 = 62 e2 6d 42 64 d3
                m = machine(mod, k={2: ALL}, zmm={18: pack_dwords(A), 3: pack_dwords(B)})
                m.step(dec(mod, [98,226,109,66,100,211])); self.assertEqual(m.zmm[18], model(B, A, ALL, 0))
                m = machine(mod, k={2: 0xAAAA}, zmm={18: pack_dwords(A), 3: pack_dwords(B)})
                m.step(dec(mod, [98,226,109,66,100,211])); self.assertEqual(m.zmm[18], model(B, A, 0xAAAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={17: pack_dwords(OLD), 18: pack_dwords(A), 3: pack_dwords(B)})
            m.step(dec(mod, [98,226,109,66,100,203]))
            lanes = [(m.zmm[17] >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
            self.assertEqual(lanes, B)
            m = machine(mod, k={2: 0}, zmm={17: pack_dwords(OLD), 18: pack_dwords(A), 3: pack_dwords(B)})
            m.step(dec(mod, [98,226,109,66,100,203])); self.assertEqual(m.zmm[17], pack_dwords(A))
            m = machine(mod, k={2: 0}, zmm={17: pack_dwords(OLD), 18: pack_dwords(A), 3: pack_dwords(B)})
            m.step(dec(mod, [98,226,109,194,100,203])); self.assertEqual(m.zmm[17], 0)
            m = machine(mod, k={2: 1 << 15}, zmm={17: pack_dwords(OLD), 18: pack_dwords(A), 3: pack_dwords(B)})
            m.step(dec(mod, [98,226,109,66,100,203]))
            self.assertEqual((m.zmm[17] >> 480) & 0xFFFFFFFF, B[15])
            self.assertEqual(m.zmm[17] & ((1 << 480) - 1), pack_dwords(A) & ((1 << 480) - 1))
if __name__ == "__main__": unittest.main()
