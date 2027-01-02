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
def pack_words(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
SRC2 = [(i * 0x0301 + 0x100A) & 0xFFFF for i in range(32)]
SRC2B = [(0xC800 - i * 0x0201) & 0xFFFF for i in range(32)]
OLD = [(i * 0x0501 + 7) & 0xFFFF for i in range(32)]
SRC1 = [0, 1, 0x3F3F, 0x4040, 0x4141, 0x7F7F, 0x8080, 0x8181, 0xBFBF, 0xC0C0, 0xFFFF, 0x2020, 0xA0A0, 0x6060, 0xE0E0, 0x1111] + [(i * 0x2501 + 11) & 0xFFFF for i in range(16)]
def model(src2, src1, old, mask, z):
    out = []
    for lane in range(32):
        if mask >> lane & 1: out.append(src2[lane])
        elif z: out.append(0)
        else: out.append(src1[lane])
    return pack_words(out)
ALL = (1 << 32) - 1
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 226, 237, 66, 102, 204], 17, ('x', 4), 290), ([98, 226, 237, 194, 102, 204], 17, ('x', 4), 298), ([98, 66, 253, 199, 102, 255], 31, ('x', 15), 271), ([98, 226, 133, 65, 102, 192], 16, ('x', 0), 497), ([98, 66, 245, 67, 102, 192], 24, ('x', 8), 275), ([98, 226, 221, 70, 102, 231], 20, ('x', 7), 326), ([98, 194, 149, 196, 102, 209], 18, ('x', 9), 476), ([98, 66, 253, 69, 102, 204], 25, ('x', 12), 261), ([98, 226, 205, 66, 102, 219], 19, ('x', 3), 354), ([98, 66, 229, 198, 102, 226], 28, ('x', 10), 318), ([98, 194, 253, 65, 102, 199], 16, ('x', 15), 257), ([98, 98, 133, 71, 102, 248], 31, ('x', 0), 503)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpblendmw", ("x", a), b, 2, cc, 6))
                base = [98,226,237,66,102,204]
                bad = []
                for idx, val in [(1,242),(1,162),(1,225),(1,227),(1,238),(2,109),(2,233),(2,236),(2,238),(2,239),(3,64),(3,74),(3,82),(3,2),(3,34),(3,98),(4,101),(4,100),(4,103),(5,12),(5,76),(5,140)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAAAAAA, 0x55555555, (1 << 31) | 1, 0xFF, 0xFF << 24, 0xFF00FF00]:
                    m = machine(mod, k={2: mask}, zmm={17: pack_words(OLD), 18: pack_words(SRC1), 4: pack_words(SRC2)})
                    m.step(dec(mod, [98,226,237,66,102,204]))
                    self.assertEqual(m.zmm[17], model(SRC2, SRC1, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(SRC2, SRC1, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack_words(OLD), 18: pack_words(SRC1), 4: pack_words(SRC2)})
                    m.step(dec(mod, [98,226,237,194,102,204]))
                    self.assertEqual(m.zmm[17], model(SRC2, SRC1, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: pack_words(OLD), 16: pack_words(SRC1), 15: pack_words(SRC2B)})
                m.step(dec(mod, [98,66,253,199,102,255])); self.assertEqual(m.zmm[31], model(SRC2B, SRC1, OLD, ALL, 1))
                m = machine(mod, k={1: 0x55555555}, zmm={16: pack_words(OLD), 31: pack_words(SRC1), 0: pack_words(SRC2)})
                m.step(dec(mod, [98,226,133,65,102,192])); self.assertEqual(m.zmm[16], model(SRC2, SRC1, OLD, 0x55555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAA}, zmm={24: pack_words(OLD), 17: pack_words(SRC1), 8: pack_words(SRC2B)})
                m.step(dec(mod, [98,66,245,67,102,192])); self.assertEqual(m.zmm[24], model(SRC2B, SRC1, OLD, 0xAAAAAAAA, 0))
                m = machine(mod, k={4: ALL}, zmm={18: pack_words(OLD), 29: pack_words(SRC1), 9: pack_words(SRC2)})
                m.step(dec(mod, [98,194,149,196,102,209])); self.assertEqual(m.zmm[18], model(SRC2, SRC1, OLD, ALL, 1))
                # dest aliases first source (zmm18): read before write
                m = machine(mod, k={2: ALL}, zmm={18: pack_words(SRC1), 4: pack_words(SRC2)})
                m.step(dec(mod, [98,226,237,66,102,212])); self.assertEqual(m.zmm[18], model(SRC2, SRC1, SRC1, ALL, 0))
                m = machine(mod, k={2: 0xAAAAAAAA}, zmm={18: pack_words(SRC1), 4: pack_words(SRC2)})
                m.step(dec(mod, [98,226,237,66,102,212])); self.assertEqual(m.zmm[18], model(SRC2, SRC1, SRC1, 0xAAAAAAAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={17: pack_words(OLD), 18: pack_words(SRC1), 4: pack_words(SRC2)})
            m.step(dec(mod, [98,226,237,66,102,204])); self.assertEqual(m.zmm[17], pack_words(SRC2))
            m = machine(mod, k={2: 0}, zmm={17: pack_words(OLD), 18: pack_words(SRC1), 4: pack_words(SRC2)})
            m.step(dec(mod, [98,226,237,66,102,204])); self.assertEqual(m.zmm[17], pack_words(SRC1))
            m = machine(mod, k={2: 0}, zmm={17: pack_words(OLD), 18: pack_words(SRC1), 4: pack_words(SRC2)})
            m.step(dec(mod, [98,226,237,194,102,204])); self.assertEqual(m.zmm[17], 0)
            m = machine(mod, k={2: 0xAAAAAAAA}, zmm={17: pack_words(OLD), 18: pack_words(SRC1), 4: pack_words(SRC2)})
            m.step(dec(mod, [98,226,237,66,102,204]))
            lanes = [(m.zmm[17] >> (16 * i)) & 0xFFFF for i in range(32)]
            self.assertEqual(lanes[:8], [SRC1[0], SRC2[1], SRC1[2], SRC2[3], SRC1[4], SRC2[5], SRC1[6], SRC2[7]])
            m = machine(mod, k={2: 1 << 31}, zmm={17: pack_words(OLD), 18: pack_words(SRC1), 4: pack_words(SRC2)})
            m.step(dec(mod, [98,226,237,66,102,204]))
            self.assertEqual((m.zmm[17] >> 496) & 0xFFFF, SRC2[31])
            self.assertEqual(m.zmm[17] & ((1 << 496) - 1), pack_words(SRC1) & ((1 << 496) - 1))
if __name__ == "__main__": unittest.main()
