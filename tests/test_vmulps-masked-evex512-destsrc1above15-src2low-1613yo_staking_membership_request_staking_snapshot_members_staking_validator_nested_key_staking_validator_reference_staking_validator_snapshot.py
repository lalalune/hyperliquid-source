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
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
SRC1 = [1.5, -2.25, 0.5, 3.0, -0.0, float("inf"), 2.0, -4.0, 0.25, 16.0, -1.0, 6.0, 0.125, -8.0, 5.0, 1e20]
SRC2 = [4.0, 2.0, -8.0, 0.25, 5.0, 0.0, -0.5, -0.5, 8.0, 0.0625, -3.0, -2.0, 64.0, 0.5, 0.25, 1e20]
SRC2B = [2.0, -1.0, 4.0, 8.0, -2.0, 2.0, 4.0, 0.25, -4.0, 2.0, 0.5, 0.5, -8.0, -0.25, 4.0, 0.5]
OLD = [10.0, 20.0, 30.0, 40.0, 50.0, 60.0, 70.0, 80.0, 90.0, 100.0, 110.0, 120.0, 130.0, 140.0, 150.0, 160.0]
def f32bits(x):
    try: return struct.unpack("<I", struct.pack("<f", x))[0]
    except OverflowError: return 0xFF800000 if x < 0 else 0x7F800000
def packf(vals): return pack([f32bits(v) for v in vals])
def model(src1, src2, old, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append(f32bits(src1[lane] * src2[lane]))
        elif z: out.append(0)
        else: out.append(f32bits(old[lane]))
    return pack(out)
ALL = (1 << 16) - 1
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,225,92,66,89,204], 17, ('x', 4), 322), ([98,225,92,194,89,204], 17, ('x', 4), 330), ([98,225,124,65,89,192], 16, ('x', 0), 257), ([98,65,4,199,89,255], 31, ('x', 15), 511), ([98,65,20,69,89,193], 24, ('x', 9), 469), ([98,225,116,67,89,226], 20, ('x', 2), 275), ([98,193,52,196,89,211], 18, ('x', 11), 412), ([98,225,108,70,89,255], 23, ('x', 7), 294), ([98,65,76,193,89,230], 28, ('x', 14), 361), ([98,193,12,71,89,216], 19, ('x', 8), 487), ([98,97,84,194,89,211], 26, ('x', 3), 346), ([98,65,36,69,89,244], 30, ('x', 12), 437)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vmulps", ("x", a), b, 64, cc, 6))
                base = [98,225,92,66,89,204]
                bad = []
                for idx, val in [(1,241),(1,161),(1,224),(1,226),(1,227),(1,233),(1,229),(2,220),(2,88),(2,93),(2,94),(2,95),(3,2),(3,34),(3,98),(3,82),(3,74),(3,64),(4,88),(4,92),(4,22),(5,76),(5,12),(5,140)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, (1 << 15) | 1, 0xFF, 0xFF00, 0x0FF0]:
                    m = machine(mod, k={2: mask}, zmm={17: packf(OLD), 20: packf(SRC1), 4: packf(SRC2)})
                    m.step(dec(mod, [98,225,92,66,89,204]))
                    self.assertEqual(m.zmm[17], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: packf(OLD), 20: packf(SRC1), 4: packf(SRC2)})
                    m.step(dec(mod, [98,225,92,194,89,204]))
                    self.assertEqual(m.zmm[17], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: packf(OLD), 15: packf(SRC2)})
                m.step(dec(mod, [98,65,4,199,89,255])); self.assertEqual(m.zmm[31], model(OLD, SRC2, OLD, ALL, 1))
                m = machine(mod, k={1: 0x5555}, zmm={16: packf(OLD), 0: packf(SRC2)})
                m.step(dec(mod, [98,225,124,65,89,192])); self.assertEqual(m.zmm[16], model(OLD, SRC2, OLD, 0x5555, 0))
                m = machine(mod, k={5: 0xAAAA}, zmm={24: packf(OLD), 29: packf(SRC1), 9: packf(SRC2B)})
                m.step(dec(mod, [98,65,20,69,89,193])); self.assertEqual(m.zmm[24], model(SRC1, SRC2B, OLD, 0xAAAA, 0))
                # dest aliases src1 (zmm17): src1 read before write, merging keeps old src1 lanes
                m = machine(mod, k={2: ALL}, zmm={17: packf(SRC1), 4: packf(SRC2)})
                m.step(dec(mod, [98,225,116,66,89,204])); self.assertEqual(m.zmm[17], model(SRC1, SRC2, SRC1, ALL, 0))
                m = machine(mod, k={2: 0xAAAA}, zmm={17: packf(SRC1), 4: packf(SRC2)})
                m.step(dec(mod, [98,225,116,66,89,204])); self.assertEqual(m.zmm[17], model(SRC1, SRC2, SRC1, 0xAAAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={17: packf(OLD), 20: packf(SRC1), 4: packf(SRC2)})
            m.step(dec(mod, [98,225,92,66,89,204]))
            lanes = [(m.zmm[17] >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
            # 1.5*4=6, -2.25*2=-4.5, 0.5*-8=-4, 3*0.25=0.75, -0*5=-0, inf*0=NaN, 2*-0.5=-1, -4*-0.5=2, 1e20*1e20=inf
            self.assertEqual(lanes[:8], [f32bits(v) for v in [6.0, -4.5, -4.0, 0.75, -0.0, -1.0, 2.0]][:5] + [0xFFC00000] + [f32bits(v) for v in [-1.0, 2.0]])
            self.assertEqual(lanes[15], 0x7F800000)
            m = machine(mod, k={2: 0}, zmm={17: packf(OLD), 20: packf(SRC1), 4: packf(SRC2)})
            m.step(dec(mod, [98,225,92,66,89,204])); self.assertEqual(m.zmm[17], packf(OLD))
            m = machine(mod, k={2: 0}, zmm={17: packf(OLD), 20: packf(SRC1), 4: packf(SRC2)})
            m.step(dec(mod, [98,225,92,194,89,204])); self.assertEqual(m.zmm[17], 0)
            m = machine(mod, k={2: 1 << 15}, zmm={17: packf(OLD), 20: packf(SRC1), 4: packf(SRC2)})
            m.step(dec(mod, [98,225,92,66,89,204]))
            self.assertEqual((m.zmm[17] >> 480) & 0xFFFFFFFF, 0x7F800000)
            self.assertEqual(m.zmm[17] & ((1 << 480) - 1), packf(OLD) & ((1 << 480) - 1))
if __name__ == "__main__": unittest.main()
