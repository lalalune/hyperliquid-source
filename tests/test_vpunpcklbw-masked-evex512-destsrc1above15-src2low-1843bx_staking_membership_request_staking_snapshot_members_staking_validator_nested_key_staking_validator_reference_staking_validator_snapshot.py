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
SRC2 = [(5 + i * 37) & 0xFF for i in range(64)]
SRC2[0] = 5; SRC2[1] = 0xFF; SRC2[2] = 9; SRC2[3] = 1; SRC2[4] = 0x80; SRC2[5] = 0x7F
SRC2B = [(0xDE + i * 7) & 0xFF for i in range(64)]
SRC1 = [(i * 53 + 11) & 0xFF for i in range(64)]
SRC1[0] = 0; SRC1[1] = 1; SRC1[2] = 0xFF; SRC1[3] = 0xFF; SRC1[4] = 0x80; SRC1[5] = 0x81
OLD = [(0xA5 + i) & 0xFF for i in range(64)]
def model(src2, src1, old, mask, z):
    unpacked = [0] * 64
    for lane128 in range(4):
        for i in range(8):
            unpacked[lane128 * 16 + 2 * i] = src1[lane128 * 16 + i]
            unpacked[lane128 * 16 + 2 * i + 1] = src2[lane128 * 16 + i]
    out = []
    for lane in range(64):
        if mask >> lane & 1: out.append(unpacked[lane])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
ALL = (1 << 64) - 1
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,225,93,66, 96,204], 17, ('x', 4), 322), ([98,225,93,194, 96,204], 17, ('x', 4), 330), ([98,225,125,65, 96,192], 16, ('x', 0), 257), ([98,65,5,199, 96,255], 31, ('x', 15), 511), ([98,65,21,69, 96,193], 24, ('x', 9), 469), ([98,225,117,67, 96,226], 20, ('x', 2), 275), ([98,193,53,196, 96,211], 18, ('x', 11), 412), ([98,225,109,70, 96,255], 23, ('x', 7), 294), ([98,65,77,193, 96,230], 28, ('x', 14), 361), ([98,193,13,71, 96,216], 19, ('x', 8), 487), ([98,97,85,194, 96,211], 26, ('x', 3), 346), ([98,65,37,69, 96,244], 30, ('x', 12), 437)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpunpcklbw", ("x", a), b, 64, cc, 6))
                base = [98,225,93,66, 96,204]
                bad = []
                for idx, val in [(1,226),(1,224),(1,227),(1,241),(1,229),(1,233),(2,221),(2,89),(2,92),(2,94),(2,95),(3,2),(3,34),(3,98),(3,82),(3,74),(3,64),(4,253),(4,254),(4,64),(4,251),(5,76),(5,12),(5,140)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, (1 << 63) | 1, 0xFF, 0xFF00, 0x0FF00FF00FF00FF0]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
                    m.step(dec(mod, [98,225,93,66, 96,204]))
                    self.assertEqual(m.zmm[17], model(SRC2, SRC1, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(SRC2, SRC1, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
                    m.step(dec(mod, [98,225,93,194, 96,204]))
                    self.assertEqual(m.zmm[17], model(SRC2, SRC1, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: pack(OLD), 15: pack(SRC2)})
                m.step(dec(mod, [98,65,5,199, 96,255])); self.assertEqual(m.zmm[31], model(SRC2, OLD, OLD, ALL, 1))
                m = machine(mod, k={1: 0x5555555555555555}, zmm={16: pack(OLD), 0: pack(SRC2)})
                m.step(dec(mod, [98,225,125,65, 96,192])); self.assertEqual(m.zmm[16], model(SRC2, OLD, OLD, 0x5555555555555555, 0))
                m = machine(mod, k={5: 0xAAAAAAAAAAAAAAAA}, zmm={24: pack(OLD), 29: pack(SRC1), 9: pack(SRC2B)})
                m.step(dec(mod, [98,65,21,69, 96,193])); self.assertEqual(m.zmm[24], model(SRC2B, SRC1, OLD, 0xAAAAAAAAAAAAAAAA, 0))
                # dest aliases src1 (zmm17): src1 read before write, merging keeps old src1 bytes
                m = machine(mod, k={2: ALL}, zmm={17: pack(SRC1), 4: pack(SRC2)})
                m.step(dec(mod, [98,225,117,66, 96,204])); self.assertEqual(m.zmm[17], model(SRC2, SRC1, SRC1, ALL, 0))
                m = machine(mod, k={2: 0xAAAAAAAAAAAAAAAA}, zmm={17: pack(SRC1), 4: pack(SRC2)})
                m.step(dec(mod, [98,225,117,66, 96,204])); self.assertEqual(m.zmm[17], model(SRC2, SRC1, SRC1, 0xAAAAAAAAAAAAAAAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
            m.step(dec(mod, [98,225,93,66, 96,204]))
            lanes = [(m.zmm[17] >> (8 * i)) & 0xFF for i in range(64)]
            # interleave low 8 bytes of each 128-bit lane:
            # src1[0],src2[0],src1[1],src2[1],... then lane resets
            want = []
            for i in range(8): want += [SRC1[i], SRC2[i]]
            self.assertEqual(lanes[:16], want)
            self.assertEqual(lanes[16], SRC1[16])
            self.assertEqual(lanes[17], SRC2[16])
            self.assertNotEqual(lanes[16], SRC1[8])
            m = machine(mod, k={2: 0}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
            m.step(dec(mod, [98,225,93,66, 96,204])); self.assertEqual(m.zmm[17], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
            m.step(dec(mod, [98,225,93,194, 96,204])); self.assertEqual(m.zmm[17], 0)
            m = machine(mod, k={2: 1 << 63}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
            m.step(dec(mod, [98,225,93,66, 96,204]))
            self.assertEqual((m.zmm[17] >> 504) & 0xFF, SRC2[55])
            self.assertEqual(m.zmm[17] & ((1 << 504) - 1), pack(OLD) & ((1 << 504) - 1))
if __name__ == "__main__": unittest.main()
