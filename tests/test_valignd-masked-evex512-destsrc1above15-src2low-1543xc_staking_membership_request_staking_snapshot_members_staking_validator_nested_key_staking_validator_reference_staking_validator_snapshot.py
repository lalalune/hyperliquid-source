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
SRC1 = [0xA0000000 + i for i in range(16)]
SRC2 = [0xB0000000 + i for i in range(16)]
OLD = [0x11111111 * (i + 1) & 0xFFFFFFFF for i in range(16)]
def model(s1, s2, old, mask, z, imm):
    concat = list(s2) + list(s1)
    count = imm & 15
    return pack([concat[lane + count] if mask >> lane & 1 else (0 if z else old[lane]) for lane in range(16)])
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,227,93,66,3,204,150], 17, ('x', 4), 77122), ([98,227,93,194,3,204,150], 17, ('x', 4), 77130), ([98,227,125,65,3,192,0], 16, ('x', 0), 257), ([98,67,5,199,3,255,255], 31, ('x', 15), 131071), ([98,67,21,69,3,193,16], 24, ('x', 9), 8661), ([98,227,117,67,3,226,3], 20, ('x', 2), 1811), ([98,195,53,196,3,211,133], 18, ('x', 11), 68508), ([98,227,109,70,3,255,15], 23, ('x', 7), 7974), ([98,67,77,193,3,230,1], 28, ('x', 14), 873), ([98,195,13,71,3,216,32], 19, ('x', 8), 16871), ([98,99,85,194,3,211,31], 26, ('x', 3), 16218), ([98,67,37,69,3,244,228], 30, ('x', 12), 117173)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("valignd", ("x", a), b, 4, cc, 7))
                base = [98,227,93,66,3,204,150]
                bad = []
                for idx, val in [(1,163),(1,243),(1,226),(1,224),(2,221),(2,89),(2,92),(2,94),(2,95),(3,2),(3,34),(3,98),(3,82),(3,74),(3,64),(4,4),(4,117),(4,0),(5,76),(5,12),(5,140)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFF, 0xAAAA, 0x5555, 0x8001, 0xFF, 0xFF00, 0x0F0F]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
                    m.step(dec(mod, [98,227,93,66,3,204,150]))
                    self.assertEqual(m.zmm[17], model(SRC1, SRC2, OLD, mask, 0, 150), hex(mask))
                    self.assertEqual(m.xmm[17], model(SRC1, SRC2, OLD, mask, 0, 150) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
                    m.step(dec(mod, [98,227,93,194,3,204,150]))
                    self.assertEqual(m.zmm[17], model(SRC1, SRC2, OLD, mask, 1, 150), hex(mask))
                for imm in list(range(18)) + [31, 32, 0x85, 0xF0, 0xFF]:
                    m = machine(mod, k={2: 0xFFFF}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
                    m.step(dec(mod, [98,227,93,66,3,204,imm]))
                    self.assertEqual(m.zmm[17], model(SRC1, SRC2, OLD, 0xFFFF, 0, imm), imm)
                # dest aliases src1 (zmm17): old dest is also the high source, read before write
                m = machine(mod, k={2: 0xAAAA}, zmm={17: pack(OLD), 4: pack(SRC2)})
                m.step(dec(mod, [98,227,117,66,3,204,3]))
                self.assertEqual(m.zmm[17], model(OLD, SRC2, OLD, 0xAAAA, 0, 3))
                m = machine(mod, k={7: 0xFFFF}, zmm={31: pack(OLD), 15: pack(SRC2)})
                m.step(dec(mod, [98,67,5,199,3,255,255])); self.assertEqual(m.zmm[31], model(OLD, SRC2, OLD, 0xFFFF, 1, 255))
                m = machine(mod, k={1: 0x5555}, zmm={16: pack(OLD), 0: pack(SRC2)})
                m.step(dec(mod, [98,227,125,65,3,192,0])); self.assertEqual(m.zmm[16], model(OLD, SRC2, OLD, 0x5555, 0, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFFFF}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
            m.step(dec(mod, [98,227,93,66,3,204,0])); self.assertEqual(m.zmm[17], pack(SRC2))
            m = machine(mod, k={2: 0xFFFF}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
            m.step(dec(mod, [98,227,93,66,3,204,15]))
            self.assertEqual(m.zmm[17], pack([SRC2[15]] + SRC1[:15]))
            m = machine(mod, k={2: 0xFFFF}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
            m.step(dec(mod, [98,227,93,66,3,204,16])); self.assertEqual(m.zmm[17], pack(SRC2))
            m = machine(mod, k={2: 0}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
            m.step(dec(mod, [98,227,93,66,3,204,3])); self.assertEqual(m.zmm[17], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
            m.step(dec(mod, [98,227,93,194,3,204,3])); self.assertEqual(m.zmm[17], 0)
            m = machine(mod, k={2: 1 << 15}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
            m.step(dec(mod, [98,227,93,66,3,204,1]))
            self.assertEqual(m.zmm[17], model(SRC1, SRC2, OLD, 1 << 15, 0, 1))
if __name__ == "__main__": unittest.main()
