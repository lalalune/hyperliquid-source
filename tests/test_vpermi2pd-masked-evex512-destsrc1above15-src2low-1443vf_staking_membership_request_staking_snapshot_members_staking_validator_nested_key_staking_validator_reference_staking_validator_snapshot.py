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
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out
def unpack_q(value):
    return [(value >> (64 * i)) & 0xFFFFFFFFFFFFFFFF for i in range(8)]
SRC1 = [0xA0 + i for i in range(8)]
SRC2 = [0xB0 + i for i in range(8)]
SRC2B = [0xC0 + i for i in range(8)]
IDX = [0, 9, 15, 8, 0xFFFFFFFFFFFFFFF3, 7, 16, 31]
def model(src2, src1, old, mask, z):
    table = list(src1) + list(src2)
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append(table[old[lane] & 15])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack_q(out)
ALL = 0xFF
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 226, 237, 66, 119, 203], 17, ('x', 3), 290), ([98, 226, 237, 194, 119, 203], 17, ('x', 3), 298), ([98, 66, 133, 199, 119, 255], 31, ('x', 15), 511), ([98, 226, 253, 65, 119, 192], 16, ('x', 0), 257), ([98, 226, 213, 67, 119, 229], 20, ('x', 5), 339), ([98, 66, 149, 197, 119, 192], 24, ('x', 8), 477), ([98, 194, 245, 70, 119, 219], 19, ('x', 11), 278), ([98, 194, 173, 68, 119, 237], 21, ('x', 13), 420), ([98, 226, 205, 66, 119, 246], 22, ('x', 6), 354), ([98, 226, 237, 65, 119, 201], 17, ('x', 1), 289), ([98, 194, 189, 69, 119, 232], 21, ('x', 8), 389), ([98, 98, 197, 71, 119, 208], 26, ('x', 0), 375)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermi2pd", ("x", a), b, 4, cc, 6))
                base = [98,226,237,66,119,203]
                bad = []
                for idx, val in [(1,242),(1,162),(1,227),(1,225),(2,109),(2,236),(2,238),(2,239),(2,233),(3,74),(3,98),(3,64),(3,34),(3,2),(4,118),(4,120),(4,0),(5,75),(5,139),(5,11)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={2: mask}, zmm={17: pack_q(IDX), 18: pack_q(SRC1), 3: pack_q(SRC2)})
                    m.step(dec(mod, [98,226,237,66,119,203]))
                    self.assertEqual(m.zmm[17], model(SRC2, SRC1, IDX, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(SRC2, SRC1, IDX, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack_q(IDX), 18: pack_q(SRC1), 3: pack_q(SRC2)})
                    m.step(dec(mod, [98,226,237,194,119,203]))
                    self.assertEqual(m.zmm[17], model(SRC2, SRC1, IDX, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: pack_q(IDX), 15: pack_q(SRC2B)})
                m.step(dec(mod, [98,66,133,199,119,255])); self.assertEqual(m.zmm[31], model(SRC2B, IDX, IDX, ALL, 1))
                m = machine(mod, k={1: 0x55}, zmm={16: pack_q(IDX), 0: pack_q(SRC2)})
                m.step(dec(mod, [98,226,253,65,119,192])); self.assertEqual(m.zmm[16], model(SRC2, IDX, IDX, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={20: pack_q(IDX), 21: pack_q(SRC1), 5: pack_q(SRC2B)})
                m.step(dec(mod, [98,226,213,67,119,229])); self.assertEqual(m.zmm[20], model(SRC2B, SRC1, IDX, 0xAA, 0))
                m = machine(mod, k={5: ALL}, zmm={24: pack_q(IDX), 29: pack_q(SRC1), 8: pack_q(SRC2)})
                m.step(dec(mod, [98,66,149,197,119,192])); self.assertEqual(m.zmm[24], model(SRC2, SRC1, IDX, ALL, 1))
                # dest/index aliases first source (zmm18): read before write
                m = machine(mod, k={2: ALL}, zmm={18: pack_q(IDX), 3: pack_q(SRC2)})
                m.step(dec(mod, [98,226,237,66,119,211])); self.assertEqual(m.zmm[18], model(SRC2, IDX, IDX, ALL, 0))
                m = machine(mod, k={2: 0xAA}, zmm={18: pack_q(IDX), 3: pack_q(SRC2)})
                m.step(dec(mod, [98,226,237,66,119,211])); self.assertEqual(m.zmm[18], model(SRC2, IDX, IDX, 0xAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={17: pack_q(IDX), 18: pack_q(SRC1), 3: pack_q(SRC2)})
            m.step(dec(mod, [98,226,237,66,119,203]))
            self.assertEqual(unpack_q(m.zmm[17]), [0xA0, 0xB1, 0xB7, 0xB0, 0xA3, 0xA7, 0xA0, 0xB7])
            m = machine(mod, k={2: 0}, zmm={17: pack_q(IDX), 18: pack_q(SRC1), 3: pack_q(SRC2)})
            m.step(dec(mod, [98,226,237,66,119,203])); self.assertEqual(m.zmm[17], pack_q(IDX))
            m = machine(mod, k={2: 0}, zmm={17: pack_q(IDX), 18: pack_q(SRC1), 3: pack_q(SRC2)})
            m.step(dec(mod, [98,226,237,194,119,203])); self.assertEqual(m.zmm[17], 0)
            m = machine(mod, k={2: 0xAA}, zmm={17: pack_q(IDX), 18: pack_q(SRC1), 3: pack_q(SRC2)})
            m.step(dec(mod, [98,226,237,66,119,203]))
            self.assertEqual(unpack_q(m.zmm[17]), [0, 0xB1, 15, 0xB0, 0xFFFFFFFFFFFFFFF3, 0xA7, 16, 0xB7])
            m = machine(mod, k={2: 1 << 7}, zmm={17: pack_q(IDX), 18: pack_q(SRC1), 3: pack_q(SRC2)})
            m.step(dec(mod, [98,226,237,66,119,203]))
            self.assertEqual(unpack_q(m.zmm[17]), IDX[:7] + [0xB7])
if __name__ == "__main__": unittest.main()
