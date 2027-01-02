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
def pack_q(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out
OLD = [0x1111111111111111 * (i + 1) for i in range(8)]
SRC1 = [0x8000000000000000, 0xFFFFFFFFFFFFFFFF, 0x0123456789ABCDEF, 0xFEDCBA9876543210, 0x8000000000000001, 0xDEADBEEFCAFEBABE, 0x00000000FFFFFFFF, 0xA5A5A5A5A5A5A5A5]
COUNTS = [0, 1, 7, 31, 63, 64, 65, 255]
COUNTS2 = [256, (1 << 64) - 1, 2, 62, 63, 64, 0, 13]
def model(old, src1, counts, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1:
            c = counts[lane]
            out.append(0 if c > 63 else src1[lane] >> c)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack_q(out)
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,226,221,66,69,204], 17, ('x', 4), 322), ([98,226,221,194,69,204], 17, ('x', 4), 330), ([98,226,253,65,69,192], 16, ('x', 0), 257), ([98,66,133,199,69,255], 31, ('x', 15), 511), ([98,66,149,69,69,193], 24, ('x', 9), 469), ([98,226,245,67,69,226], 20, ('x', 2), 275), ([98,194,181,196,69,211], 18, ('x', 11), 412), ([98,226,237,70,69,255], 23, ('x', 7), 294), ([98,66,205,193,69,230], 28, ('x', 14), 361), ([98,194,141,71,69,216], 19, ('x', 8), 487), ([98,98,213,194,69,211], 26, ('x', 3), 346), ([98,66,165,69,69,244], 30, ('x', 12), 437)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpsrlvq", ("x", a), b, 64, cc, 6))
                base = [98,226,221,66,69,204]
                bad = []
                for idx, val in [(1,242),(1,162),(1,227),(1,225),(1,224),(1,234),(2,93),(2,220),(2,222),(2,223),(2,217),(3,2),(3,34),(3,98),(3,82),(3,74),(3,64),(4,70),(4,71),(4,68),(4,0),(5,76),(5,12),(5,140)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0xA5]:
                    m = machine(mod, k={2: mask}, zmm={17: pack_q(OLD), 20: pack_q(SRC1), 4: pack_q(COUNTS)})
                    m.step(dec(mod, [98,226,221,66,69,204]))
                    self.assertEqual(m.zmm[17], model(OLD, SRC1, COUNTS, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(OLD, SRC1, COUNTS, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack_q(OLD), 20: pack_q(SRC1), 4: pack_q(COUNTS2)})
                    m.step(dec(mod, [98,226,221,194,69,204]))
                    self.assertEqual(m.zmm[17], model(OLD, SRC1, COUNTS2, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFF}, zmm={31: pack_q(OLD), 15: pack_q(COUNTS)})
                m.step(dec(mod, [98,66,133,199,69,255])); self.assertEqual(m.zmm[31], model(OLD, OLD, COUNTS, 0xFF, 1))
                m = machine(mod, k={1: 0x55}, zmm={16: pack_q(OLD), 0: pack_q(COUNTS2)})
                m.step(dec(mod, [98,226,253,65,69,192])); self.assertEqual(m.zmm[16], model(OLD, OLD, COUNTS2, 0x55, 0))
                m = machine(mod, k={5: 0xAA}, zmm={24: pack_q(OLD), 29: pack_q(SRC1), 9: pack_q(COUNTS)})
                m.step(dec(mod, [98,66,149,69,69,193])); self.assertEqual(m.zmm[24], model(OLD, SRC1, COUNTS, 0xAA, 0))
                m = machine(mod, k={1: 0xFF}, zmm={28: pack_q(OLD), 22: pack_q(SRC1), 14: pack_q(COUNTS2)})
                m.step(dec(mod, [98,66,205,193,69,230])); self.assertEqual(m.zmm[28], model(OLD, SRC1, COUNTS2, 0xFF, 1))
                # dest aliases src1 (zmm17): read before write
                m = machine(mod, k={2: 0xFF}, zmm={17: pack_q(SRC1), 4: pack_q(COUNTS)})
                m.step(dec(mod, [98,226,245,66,69,204])); self.assertEqual(m.zmm[17], model(SRC1, SRC1, COUNTS, 0xFF, 0))
                m = machine(mod, k={2: 0xAA}, zmm={17: pack_q(SRC1), 4: pack_q(COUNTS2)})
                m.step(dec(mod, [98,226,245,66,69,204])); self.assertEqual(m.zmm[17], model(SRC1, SRC1, COUNTS2, 0xAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFF}, zmm={17: pack_q(OLD), 20: pack_q(SRC1), 4: pack_q(COUNTS)})
            m.step(dec(mod, [98,226,221,66,69,204]))
            lanes = [(m.zmm[17] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)]
            # count 0 identity, 1 logical (sign bit cleared), 63 -> 1 or 0,
            # 64/65/255 -> 0 (whole count, not modulo 64)
            self.assertEqual(lanes, [SRC1[0], SRC1[1] >> 1, SRC1[2] >> 7, SRC1[3] >> 31, SRC1[4] >> 63, 0, 0, 0])
            m = machine(mod, k={2: 0xFF}, zmm={17: pack_q(OLD), 20: pack_q(SRC1), 4: pack_q(COUNTS2)})
            m.step(dec(mod, [98,226,221,66,69,204]))
            lanes = [(m.zmm[17] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)]
            # count 256 and 2^64-1 -> 0 (whole qword count, low byte ignored)
            self.assertEqual(lanes[:2], [0, 0])
            m = machine(mod, k={2: 0}, zmm={17: pack_q(OLD), 20: pack_q(SRC1), 4: pack_q(COUNTS)})
            m.step(dec(mod, [98,226,221,66,69,204])); self.assertEqual(m.zmm[17], pack_q(OLD))
            m = machine(mod, k={2: 0}, zmm={17: pack_q(OLD), 20: pack_q(SRC1), 4: pack_q(COUNTS)})
            m.step(dec(mod, [98,226,221,194,69,204])); self.assertEqual(m.zmm[17], 0)
            m = machine(mod, k={2: 0x80}, zmm={17: pack_q(OLD), 20: pack_q(SRC1), 4: pack_q(COUNTS)})
            m.step(dec(mod, [98,226,221,66,69,204]))
            self.assertEqual((m.zmm[17] >> 448) & ((1 << 64) - 1), SRC1[7] >> 255 if False else 0)
            self.assertEqual(m.zmm[17] & ((1 << 448) - 1), pack_q(OLD) & ((1 << 448) - 1))
if __name__ == "__main__": unittest.main()
