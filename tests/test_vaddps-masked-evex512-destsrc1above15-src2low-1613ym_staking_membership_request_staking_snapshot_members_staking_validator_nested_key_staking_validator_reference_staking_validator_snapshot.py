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
SRC1 = [0x3F800000,0x40000000,0xBFC00000,0,0x80000000,0x7F800000,0xFF800000,0x7FC00001,0x7F800001,0x3DCCCCCD,0x42C80000,1,0xC0200000,0x4B000001,0x7F7FFFFF,0x3F000000]
SRC2 = [0x40000000,0xC0000000,0x3FC00000,0x80000000,0x80000000,0x3F800000,0x7F800000,0x3F800000,0x3F800000,0x3DCCCCCD,0xBF800000,1,0x40200000,0x4B000001,0x7F7FFFFF,0x3F000000]
OLD = [(0xA5000000 + i) & 0xFFFFFFFF for i in range(16)]
def fadd(a, b):
    for v in (a, b):
        if v & 0x7F800000 == 0x7F800000 and v & 0x007FFFFF: return v | 0x00400000
    if a & 0x7FFFFFFF == 0x7F800000 and b & 0x7FFFFFFF == 0x7F800000 and (a ^ b) >> 31: return 0xFFC00000
    t = struct.unpack("<f", struct.pack("<I", a))[0] + struct.unpack("<f", struct.pack("<I", b))[0]
    try: return struct.unpack("<I", struct.pack("<f", t))[0]
    except OverflowError: return 0xFF800000 if t < 0 else 0x7F800000
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append(fadd(s1[lane], s2[lane]))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
ALL = (1 << 16) - 1
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,225,92,66,88,204], 17, ('x', 4), 322), ([98,225,92,194,88,204], 17, ('x', 4), 330), ([98,225,124,65,88,192], 16, ('x', 0), 257), ([98,65,4,199,88,255], 31, ('x', 15), 511), ([98,65,20,69,88,193], 24, ('x', 9), 469), ([98,225,116,67,88,226], 20, ('x', 2), 275), ([98,193,52,196,88,211], 18, ('x', 11), 412), ([98,225,108,70,88,255], 23, ('x', 7), 294), ([98,65,76,193,88,230], 28, ('x', 14), 361), ([98,193,12,71,88,216], 19, ('x', 8), 487), ([98,97,84,194,88,211], 26, ('x', 3), 346), ([98,65,36,69,88,244], 30, ('x', 12), 437)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vaddps", ("x", a), b, 16, cc, 6))
                base = [98,225,92,66,88,204]
                bad = []
                for idx, val in [(1,161),(1,241),(1,224),(1,227),(1,226),(2,220),(2,93),(2,94),(2,88),(3,82),(3,74),(3,98),(3,2),(3,64),(4,89),(4,92),(4,0),(5,12),(5,140)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, (1 << 15) | 1, 0xFF, 0xFF00, 0x0FF0]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
                    m.step(dec(mod, [98,225,92,66,88,204]))
                    self.assertEqual(m.zmm[17], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
                    m.step(dec(mod, [98,225,92,194,88,204]))
                    self.assertEqual(m.zmm[17], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: pack(OLD), 15: pack(SRC2)})
                m.step(dec(mod, [98,65,4,199,88,255])); self.assertEqual(m.zmm[31], model(OLD, SRC2, OLD, ALL, 1))
                m = machine(mod, k={1: 0x5555}, zmm={16: pack(OLD), 0: pack(SRC2)})
                m.step(dec(mod, [98,225,124,65,88,192])); self.assertEqual(m.zmm[16], model(OLD, SRC2, OLD, 0x5555, 0))
                m = machine(mod, k={5: 0xAAAA}, zmm={24: pack(OLD), 29: pack(SRC1), 9: pack(SRC2)})
                m.step(dec(mod, [98,65,20,69,88,193])); self.assertEqual(m.zmm[24], model(SRC1, SRC2, OLD, 0xAAAA, 0))
                # dest aliases src1 (zmm17): src1 read before write, merging keeps old src1 lanes
                m = machine(mod, k={2: ALL}, zmm={17: pack(SRC1), 4: pack(SRC2)})
                m.step(dec(mod, [98,225,116,66,88,204])); self.assertEqual(m.zmm[17], model(SRC1, SRC2, SRC1, ALL, 0))
                m = machine(mod, k={2: 0xAAAA}, zmm={17: pack(SRC1), 4: pack(SRC2)})
                m.step(dec(mod, [98,225,116,66,88,204])); self.assertEqual(m.zmm[17], model(SRC1, SRC2, SRC1, 0xAAAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
            m.step(dec(mod, [98,225,92,66,88,204]))
            lanes = [(m.zmm[17] >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
            self.assertEqual(lanes[0], 0x40400000)  # 1.0+2.0=3.0
            self.assertEqual(lanes[1], 0)  # 2.0 + -2.0 = +0
            self.assertEqual(lanes[3], 0)  # +0 + -0 = +0
            self.assertEqual(lanes[4], 0x80000000)  # -0 + -0 = -0
            self.assertEqual(lanes[5], 0x7F800000)  # Inf
            self.assertEqual(lanes[6], 0xFFC00000)  # -Inf + Inf indefinite QNaN
            self.assertEqual(lanes[7], 0x7FC00001)  # QNaN payload kept
            self.assertEqual(lanes[8], 0x7FC00001)  # SNaN quieted
            self.assertEqual(lanes[11], 2)  # denormal + denormal
            self.assertEqual(lanes[14], 0x7F800000)  # overflow to Inf
            self.assertEqual(lanes[15], 0x3F800000)  # 0.5+0.5=1.0
            m = machine(mod, k={2: 0}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
            m.step(dec(mod, [98,225,92,66,88,204])); self.assertEqual(m.zmm[17], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
            m.step(dec(mod, [98,225,92,194,88,204])); self.assertEqual(m.zmm[17], 0)
            m = machine(mod, k={2: 1 << 15}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
            m.step(dec(mod, [98,225,92,66,88,204]))
            self.assertEqual((m.zmm[17] >> 480) & 0xFFFFFFFF, 0x3F800000)
            self.assertEqual(m.zmm[17] & ((1 << 480) - 1), pack(OLD) & ((1 << 480) - 1))
if __name__ == "__main__": unittest.main()
