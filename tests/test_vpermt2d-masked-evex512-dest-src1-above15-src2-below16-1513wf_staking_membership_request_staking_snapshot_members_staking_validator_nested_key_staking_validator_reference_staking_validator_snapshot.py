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
def pack_d(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
def model(old, index, table2, mask, z):
    table = old + table2
    return pack_d([table[index[i] & 31] if mask >> i & 1 else 0 if z else old[i] for i in range(16)])
T1 = [0x1000 + i for i in range(16)]
T2 = [0x2000 + 16 * i for i in range(16)]
IDX = [0, 15, 16, 31, 1, 17, 30, 14, 0xFFFFFFE2, 0x12345613, 8, 24, 7, 23, 9, 25]
T1B = [(i * 0x11111111) & 0xFFFFFFFF for i in range(16)]
T2B = [((15 - i) * 0x01010101) & 0xFFFFFFFF for i in range(16)]
IDXB = [31 - i for i in range(16)]
class DestSrc1Above15Src2Below16(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 226, 93, 66, 126, 204], 17, 4, 322), ([98, 226, 93, 194, 126, 204], 17, 4, 330), ([98, 226, 125, 65, 126, 192], 16, 0, 257), ([98, 66, 5, 199, 126, 255], 31, 15, 511), ([98, 66, 21, 69, 126, 193], 24, 9, 469), ([98, 226, 117, 67, 126, 226], 20, 2, 275), ([98, 194, 53, 196, 126, 211], 18, 11, 412), ([98, 226, 109, 70, 126, 255], 23, 7, 294), ([98, 66, 77, 193, 126, 230], 28, 14, 361), ([98, 194, 13, 71, 126, 216], 19, 8, 487), ([98, 98, 85, 194, 126, 211], 26, 3, 346), ([98, 66, 37, 69, 126, 244], 30, 12, 437)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermt2d", ("x", a), ("x", b), 16, cc, 6))
                base = [98,226,93,66,126,204]
                bad = []
                for idx, val in [(1,162),(1,242),(1,225),(1,224),(1,227),(2,221),(2,89),(2,92),(2,94),(2,95),(3,2),(3,34),(3,98),(3,82),(3,74),(3,64),(4,125),(4,127),(5,12),(5,76),(5,140)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFF, 0xAAAA, 0x5555, 0x3C3C, 0x8001, 0x5A5A]:
                    for z, raw in [(0, [98,226,93,66,126,204]), (1, [98,226,93,194,126,204])]:
                        m = machine(mod, k={2: mask}, zmm={17: pack_d(T1), 20: pack_d(IDX), 4: pack_d(T2)})
                        m.step(dec(mod, raw))
                        self.assertEqual(m.zmm[17], model(T1, IDX, T2, mask, z))
                        self.assertEqual(m.xmm[17], model(T1, IDX, T2, mask, z) & ((1 << 128) - 1))
                m = machine(mod, k={7: 0xA5A5}, zmm={31: pack_d(T1B), 15: pack_d(T2B)})
                m.step(dec(mod, [98, 66, 5, 199, 126, 255]))
                self.assertEqual(m.zmm[31], model(T1B, T1B, T2B, 0xA5A5, 1))
                m = machine(mod, k={1: 0x0F0F}, zmm={16: pack_d(IDX), 0: pack_d(T2)})
                m.step(dec(mod, [98, 226, 125, 65, 126, 192]))
                self.assertEqual(m.zmm[16], model(IDX, IDX, T2, 0x0F0F, 0))
                m = machine(mod, k={5: 0xC33C}, zmm={24: pack_d(T1B), 29: pack_d(IDXB), 9: pack_d(T2B)})
                m.step(dec(mod, [98, 66, 21, 69, 126, 193]))
                self.assertEqual(m.zmm[24], model(T1B, IDXB, T2B, 0xC33C, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFFFF}, zmm={17: pack_d(T1), 20: pack_d(IDX), 4: pack_d(T2)})
            m.step(dec(mod, [98,226,93,66,126,204])); self.assertEqual(m.zmm[17], model(T1, IDX, T2, 0xFFFF, 0))
            m = machine(mod, k={2: 0}, zmm={17: pack_d(T1), 20: pack_d(IDX), 4: pack_d(T2)})
            m.step(dec(mod, [98,226,93,66,126,204])); self.assertEqual(m.zmm[17], pack_d(T1))
            m = machine(mod, k={2: 0}, zmm={17: pack_d(T1), 20: pack_d(IDX), 4: pack_d(T2)})
            m.step(dec(mod, [98,226,93,194,126,204])); self.assertEqual(m.zmm[17], 0)
            m = machine(mod, k={2: 0x000F}, zmm={17: pack_d(T1), 20: pack_d([0,16,31,15] + [0]*12), 4: pack_d(T2)})
            m.step(dec(mod, [98,226,93,66,126,204]))
            self.assertEqual(m.zmm[17] & ((1 << 128) - 1), pack_d([T1[0],T2[0],T2[15],T1[15]]))
if __name__ == "__main__": unittest.main()
