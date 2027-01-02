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
def pack_dw(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
S1 = [(0x3F800000 + i * 0x01010101) & 0xFFFFFFFF for i in range(16)]
S2 = [(0xBF000000 + i * 0x11111111) & 0xFFFFFFFF for i in range(16)]
S1B = [0x7F7FFFFF - i * 0x00010001 for i in range(16)]
OLD = [0xDEADBEEF - i for i in range(16)]
def model(s1, s2, mask, z):
    return pack_dw([s2[i] if mask >> i & 1 else (0 if z else s1[i]) for i in range(16)])
ALL = (1 << 16) - 1
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,226,93,66,101,204], 17, ('x', 4), 322), ([98,226,93,194,101,204], 17, ('x', 4), 330), ([98,226,125,65,101,192], 16, ('x', 0), 257), ([98,66,5,199,101,255], 31, ('x', 15), 511), ([98,66,21,69,101,193], 24, ('x', 9), 469), ([98,226,117,67,101,226], 20, ('x', 2), 275), ([98,194,53,196,101,211], 18, ('x', 11), 412), ([98,226,109,70,101,255], 23, ('x', 7), 294), ([98,66,77,193,101,230], 28, ('x', 14), 361), ([98,194,13,71,101,216], 19, ('x', 8), 487), ([98,98,85,194,101,211], 26, ('x', 3), 346), ([98,66,37,69,101,244], 30, ('x', 12), 437)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vblendmps", ("x", a), b, 64, cc, 6))
                base = [98,226,93,66,101,204]
                bad = []
                for idx, val in [(1,242),(1,162),(1,227),(1,225),(1,224),(1,234),(2,221),(2,89),(2,92),(2,94),(2,95),(3,2),(3,34),(3,98),(3,82),(3,74),(3,64),(4,117),(4,100),(4,0),(5,76),(5,12),(5,140)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, (1 << 15) | 1, 0xFF, 0xFF00, 0xF0F0, ALL | (0xFFFF << 16)]:
                    m = machine(mod, k={2: mask}, zmm={17: pack_dw(OLD), 20: pack_dw(S1), 4: pack_dw(S2)})
                    m.step(dec(mod, [98,226,93,66,101,204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack_dw(OLD), 20: pack_dw(S1), 4: pack_dw(S2)})
                    m.step(dec(mod, [98,226,93,194,101,204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: pack_dw(S1), 15: pack_dw(S2)})
                m.step(dec(mod, [98,66,5,199,101,255])); self.assertEqual(m.zmm[31], model(S1, S2, ALL, 1))
                m = machine(mod, k={1: 0x5555}, zmm={16: pack_dw(S1), 0: pack_dw(S2)})
                m.step(dec(mod, [98,226,125,65,101,192])); self.assertEqual(m.zmm[16], model(S1, S2, 0x5555, 0))
                m = machine(mod, k={5: 0xAAAA}, zmm={24: pack_dw(OLD), 29: pack_dw(S1B), 9: pack_dw(S2)})
                m.step(dec(mod, [98,66,21,69,101,193])); self.assertEqual(m.zmm[24], model(S1B, S2, 0xAAAA, 0))
                m = machine(mod, k={1: 0x1234}, zmm={28: pack_dw(OLD), 22: pack_dw(S1), 14: pack_dw(S2)})
                m.step(dec(mod, [98,66,77,193,101,230])); self.assertEqual(m.zmm[28], model(S1, S2, 0x1234, 1))
                # dest aliases src1 (zmm17): src1 read before write, old dest = src1
                m = machine(mod, k={2: 0xAAAA}, zmm={17: pack_dw(S1), 4: pack_dw(S2)})
                m.step(dec(mod, [98,226,117,66,101,204])); self.assertEqual(m.zmm[17], model(S1, S2, 0xAAAA, 0))
                m = machine(mod, k={2: 0x5555}, zmm={17: pack_dw(S1), 4: pack_dw(S2)})
                m.step(dec(mod, [98,226,117,194,101,204])); self.assertEqual(m.zmm[17], model(S1, S2, 0x5555, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0}, zmm={17: pack_dw(OLD), 20: pack_dw(S1), 4: pack_dw(S2)})
            m.step(dec(mod, [98,226,93,66,101,204])); self.assertEqual(m.zmm[17], pack_dw(S1))
            m = machine(mod, k={2: 0}, zmm={17: pack_dw(OLD), 20: pack_dw(S1), 4: pack_dw(S2)})
            m.step(dec(mod, [98,226,93,194,101,204])); self.assertEqual(m.zmm[17], 0)
            m = machine(mod, k={2: ALL}, zmm={17: pack_dw(OLD), 20: pack_dw(S1), 4: pack_dw(S2)})
            m.step(dec(mod, [98,226,93,66,101,204])); self.assertEqual(m.zmm[17], pack_dw(S2))
            m = machine(mod, k={2: 1 << 15}, zmm={17: pack_dw(OLD), 20: pack_dw(S1), 4: pack_dw(S2)})
            m.step(dec(mod, [98,226,93,66,101,204]))
            self.assertEqual((m.zmm[17] >> 480) & 0xFFFFFFFF, S2[15])
            self.assertEqual(m.zmm[17] & ((1 << 480) - 1), pack_dw(S1) & ((1 << 480) - 1))
if __name__ == "__main__": unittest.main()
