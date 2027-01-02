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
def model(old, index, table, mask, z):
    return pack_q([table[index[i] & 7] if mask >> i & 1 else 0 if z else old[i] for i in range(8)])
T1 = [0x1000 + i for i in range(8)]
T2 = [0x200000000000 + 16 * i for i in range(8)]
IDX = [0, 7, 1, 6, 0xFFFFFFFFFFFFFFFA, 0x123456789ABCDEF3, 5, 4]
T1B = [(i * 0x1111111111111111) & 0xFFFFFFFFFFFFFFFF for i in range(8)]
T2B = [((7 - i) * 0x0101010101010101) & 0xFFFFFFFFFFFFFFFF for i in range(8)]
IDXB = [7 - i for i in range(8)]
class DestSrc1Above15Src2Below16(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 226, 221, 66, 54, 204], 17, 4, 322), ([98, 226, 221, 194, 54, 204], 17, 4, 330), ([98, 226, 253, 65, 54, 192], 16, 0, 257), ([98, 66, 133, 199, 54, 255], 31, 15, 511), ([98, 66, 149, 69, 54, 193], 24, 9, 469), ([98, 226, 245, 67, 54, 226], 20, 2, 275), ([98, 194, 181, 196, 54, 211], 18, 11, 412), ([98, 226, 237, 70, 54, 255], 23, 7, 294), ([98, 66, 205, 193, 54, 230], 28, 14, 361), ([98, 194, 141, 71, 54, 216], 19, 8, 487), ([98, 98, 213, 194, 54, 211], 26, 3, 346), ([98, 66, 165, 69, 54, 244], 30, 12, 437)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermq", ("x", a), ("x", b), 16, cc, 6))
                base = [98,226,221,66,54,204]
                bad = []
                for idx, val in [(1,162),(1,242),(1,225),(1,224),(1,227),(2,93),(2,217),(2,220),(2,222),(2,223),(3,2),(3,34),(3,82),(3,74),(3,64),(4,53),(4,55),(5,12),(5,76),(5,140)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFF, 0xAA, 0x55, 0x3C, 0x81, 0x5A]:
                    for z, raw in [(0, [98,226,221,66,54,204]), (1, [98,226,221,194,54,204])]:
                        m = machine(mod, k={2: mask}, zmm={17: pack_q(T1), 20: pack_q(IDX), 4: pack_q(T2)})
                        m.step(dec(mod, raw))
                        self.assertEqual(m.zmm[17], model(T1, IDX, T2, mask, z))
                        self.assertEqual(m.xmm[17], model(T1, IDX, T2, mask, z) & ((1 << 128) - 1))
                m = machine(mod, k={7: 0xA5}, zmm={31: pack_q(T1B), 15: pack_q(T2B)})
                m.step(dec(mod, [98, 66, 133, 199, 54, 255]))
                self.assertEqual(m.zmm[31], model(T1B, T1B, T2B, 0xA5, 1))
                m = machine(mod, k={1: 0x0F}, zmm={16: pack_q(IDX), 0: pack_q(T2)})
                m.step(dec(mod, [98, 226, 253, 65, 54, 192]))
                self.assertEqual(m.zmm[16], model(IDX, IDX, T2, 0x0F, 0))
                m = machine(mod, k={5: 0xC3}, zmm={24: pack_q(T1B), 29: pack_q(IDXB), 9: pack_q(T2B)})
                m.step(dec(mod, [98, 66, 149, 69, 54, 193]))
                self.assertEqual(m.zmm[24], model(T1B, IDXB, T2B, 0xC3, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFF}, zmm={17: pack_q(T1), 20: pack_q(IDX), 4: pack_q(T2)})
            m.step(dec(mod, [98,226,221,66,54,204])); self.assertEqual(m.zmm[17], model(T1, IDX, T2, 0xFF, 0))
            m = machine(mod, k={2: 0}, zmm={17: pack_q(T1), 20: pack_q(IDX), 4: pack_q(T2)})
            m.step(dec(mod, [98,226,221,66,54,204])); self.assertEqual(m.zmm[17], pack_q(T1))
            m = machine(mod, k={2: 0}, zmm={17: pack_q(T1), 20: pack_q(IDX), 4: pack_q(T2)})
            m.step(dec(mod, [98,226,221,194,54,204])); self.assertEqual(m.zmm[17], 0)
            m = machine(mod, k={2: 0x0F}, zmm={17: pack_q(T1), 20: pack_q([0,7,3,5,0,0,0,0]), 4: pack_q(T2)})
            m.step(dec(mod, [98,226,221,66,54,204]))
            self.assertEqual(m.zmm[17] & ((1 << 128) - 1), pack_q([T2[0],T2[7]]))
if __name__ == "__main__": unittest.main()
