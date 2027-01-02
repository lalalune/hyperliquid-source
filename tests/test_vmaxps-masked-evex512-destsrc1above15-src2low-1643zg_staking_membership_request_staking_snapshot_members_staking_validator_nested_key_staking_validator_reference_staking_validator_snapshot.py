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
def fbits(x):
    return struct.unpack("<I", struct.pack("<f", x))[0]
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
NAN1 = 0x7FC00001
SNAN = 0x7F800001
INF = 0x7F800000
NINF = 0xFF800000
SRC1 = [fbits(1.5), fbits(3.0), NAN1, fbits(2.0), 0x00000000, 0x80000000, INF, NINF, fbits(-1.5), fbits(0.1), fbits(1e30), fbits(-0.5), SNAN, fbits(123.25), fbits(-7.0), fbits(4.0)]
SRC2 = [fbits(2.5), fbits(-1.0), fbits(1.0), 0x7FC12345, 0x80000000, 0x00000000, fbits(1e30), fbits(-1.0), fbits(-2.5), fbits(0.1), INF, fbits(-0.5), fbits(9.0), fbits(123.5), fbits(-7.0), fbits(3.999)]
SRC2B = [fbits(float(i) - 8.0) for i in range(16)]
OLD = [(0xA5000000 + i) & 0xFFFFFFFF for i in range(16)]
def lane_max(a_bits, b_bits):
    a = struct.unpack("<f", struct.pack("<I", a_bits))[0]
    b = struct.unpack("<f", struct.pack("<I", b_bits))[0]
    return a_bits if a > b else b_bits
def model(src2, src1, old, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append(lane_max(src1[lane], src2[lane]))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
ALL = (1 << 16) - 1
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,225,92,66, 95,204], 17, ('x', 4), 322), ([98,225,92,194, 95,204], 17, ('x', 4), 330), ([98,225,124,65, 95,192], 16, ('x', 0), 257), ([98,65,4,199, 95,255], 31, ('x', 15), 511), ([98,65,20,69, 95,193], 24, ('x', 9), 469), ([98,225,116,67, 95,226], 20, ('x', 2), 275), ([98,193,52,196, 95,211], 18, ('x', 11), 412), ([98,225,108,70, 95,255], 23, ('x', 7), 294), ([98,65,76,193, 95,230], 28, ('x', 14), 361), ([98,193,12,71, 95,216], 19, ('x', 8), 487), ([98,97,84,194, 95,211], 26, ('x', 3), 346), ([98,65,36,69, 95,244], 30, ('x', 12), 437)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vmaxps", ("x", a), b, 64, cc, 6))
                base = [98,225,92,66, 95,204]
                bad = []
                for idx, val in [(1,161),(1,241),(1,226),(1,224),(1,227),(1,233),(2,220),(2,88),(2,93),(2,94),(2,95),(3,2),(3,34),(3,98),(3,82),(3,74),(3,64),(4,94),(4,64),(4,93),(5,76),(5,12),(5,140)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, (1 << 15) | 1, 0xFF, 0xFF00, 0x0FF0]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
                    m.step(dec(mod, [98,225,92,66, 95,204]))
                    self.assertEqual(m.zmm[17], model(SRC2, SRC1, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(SRC2, SRC1, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
                    m.step(dec(mod, [98,225,92,194, 95,204]))
                    self.assertEqual(m.zmm[17], model(SRC2, SRC1, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: pack(OLD), 15: pack(SRC2)})
                m.step(dec(mod, [98,65,4,199, 95,255])); self.assertEqual(m.zmm[31], model(SRC2, OLD, OLD, ALL, 1))
                m = machine(mod, k={1: 0x5555}, zmm={16: pack(OLD), 0: pack(SRC2)})
                m.step(dec(mod, [98,225,124,65, 95,192])); self.assertEqual(m.zmm[16], model(SRC2, OLD, OLD, 0x5555, 0))
                m = machine(mod, k={5: 0xAAAA}, zmm={24: pack(OLD), 29: pack(SRC1), 9: pack(SRC2B)})
                m.step(dec(mod, [98,65,20,69, 95,193])); self.assertEqual(m.zmm[24], model(SRC2B, SRC1, OLD, 0xAAAA, 0))
                # dest aliases src1 (zmm17): src1 read before write, merging keeps old src1 lanes
                m = machine(mod, k={2: ALL}, zmm={17: pack(SRC1), 4: pack(SRC2)})
                m.step(dec(mod, [98,225,116,66, 95,204])); self.assertEqual(m.zmm[17], model(SRC2, SRC1, SRC1, ALL, 0))
                m = machine(mod, k={2: 0xAAAA}, zmm={17: pack(SRC1), 4: pack(SRC2)})
                m.step(dec(mod, [98,225,116,66, 95,204])); self.assertEqual(m.zmm[17], model(SRC2, SRC1, SRC1, 0xAAAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
            m.step(dec(mod, [98,225,92,66, 95,204]))
            lanes = [(m.zmm[17] >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
            # max(1.5,2.5)=2.5, max(3,-1)=3, NaN src1 -> src2 1.0,
            # src2 QNaN kept bitwise, +0/-0 -> -0 (src2), -0/+0 -> +0,
            # inf beats 1e30, -inf loses to -1, -1.5 beats -2.5,
            # equal 0.1 -> src2, 1e30 loses to inf, equal -0.5 -> src2,
            # SNaN src1 -> src2 9.0, 123.25 loses to 123.5,
            # equal -7 -> src2, 4.0 beats 3.999
            self.assertEqual(lanes, [fbits(2.5), fbits(3.0), fbits(1.0), 0x7FC12345, 0x80000000, 0x00000000, INF, fbits(-1.0), fbits(-1.5), fbits(0.1), INF, fbits(-0.5), fbits(9.0), fbits(123.5), fbits(-7.0), fbits(4.0)])
            m = machine(mod, k={2: 0}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
            m.step(dec(mod, [98,225,92,66, 95,204])); self.assertEqual(m.zmm[17], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
            m.step(dec(mod, [98,225,92,194, 95,204])); self.assertEqual(m.zmm[17], 0)
            m = machine(mod, k={2: 1 << 15}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
            m.step(dec(mod, [98,225,92,66, 95,204]))
            self.assertEqual((m.zmm[17] >> 480) & 0xFFFFFFFF, fbits(4.0))
            self.assertEqual(m.zmm[17] & ((1 << 480) - 1), pack(OLD) & ((1 << 480) - 1))
if __name__ == "__main__": unittest.main()
