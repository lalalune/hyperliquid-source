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
IDX = [0, 7, 8, 15, 3, 12, 0xFFFFFFFFFFFFFFF9, 0x123456789ABCDEFE]
IDX2 = [15, 14, 13, 12, 11, 10, 9, 8]
T1 = [0x1000 + i for i in range(8)]
T2 = [0x2000 + i for i in range(8)]
def model(idx, t1, t2, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1:
            sel = idx[lane] & 0xF
            out.append(t2[sel & 7] if sel >> 3 else t1[sel & 7])
        elif z: out.append(0)
        else: out.append(idx[lane])
    return pack_q(out)
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 178, 229, 74, 119, 209], 2, ('x', 17), 50), ([98, 178, 229, 202, 119, 209], 2, ('x', 17), 58), ([98, 18, 253, 207, 119, 255], 15, ('x', 31), 15), ([98, 178, 133, 73, 119, 192], 0, ('x', 16), 241), ([98, 50, 213, 75, 119, 204], 9, ('x', 20), 83), ([98, 18, 141, 205, 119, 197], 8, ('x', 29), 237), ([98, 178, 245, 78, 119, 251], 7, ('x', 19), 22), ([98, 178, 173, 76, 119, 221], 3, ('x', 21), 164), ([98, 50, 205, 74, 119, 230], 12, ('x', 22), 98), ([98, 178, 237, 73, 119, 201], 1, ('x', 17), 33), ([98, 146, 189, 73, 119, 232], 5, ('x', 24), 129), ([98, 50, 197, 79, 119, 208], 10, ('x', 16), 119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermi2pd", ("x", a), b, 8, cc, 6))
                base = [98,178,229,74,119,209]
                bad = []
                for idx, val in [(1,242),(1,179),(1,177),(1,176),(1,210),(1,162),(2,101),(2,225),(2,231),(2,228),(2,230),(3,72),(3,10),(3,42),(3,106),(3,90),(3,66),(4,118),(4,120),(4,0),(5,17),(5,81),(5,145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack_q(IDX), 3: pack_q(T1), 17: pack_q(T2)})
                    m.step(dec(mod, [98,178,229,74,119,209]))
                    self.assertEqual(m.zmm[2], model(IDX, T1, T2, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(IDX, T1, T2, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack_q(IDX), 3: pack_q(T1), 17: pack_q(T2)})
                    m.step(dec(mod, [98,178,229,202,119,209]))
                    self.assertEqual(m.zmm[2], model(IDX, T1, T2, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFF}, zmm={15: pack_q(IDX2), 0: pack_q(T1), 31: pack_q(T2)})
                m.step(dec(mod, [98,18,253,207,119,255])); self.assertEqual(m.zmm[15], model(IDX2, T1, T2, 0xFF, 1))
                m = machine(mod, k={1: 0x55}, zmm={0: pack_q(IDX), 15: pack_q(T1), 16: pack_q(T2)})
                m.step(dec(mod, [98,178,133,73,119,192])); self.assertEqual(m.zmm[0], model(IDX, T1, T2, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack_q(IDX2), 5: pack_q(T1), 20: pack_q(T2)})
                m.step(dec(mod, [98,50,213,75,119,204])); self.assertEqual(m.zmm[9], model(IDX2, T1, T2, 0xAA, 0))
                m = machine(mod, k={5: 0xFF}, zmm={8: pack_q(IDX), 14: pack_q(T1), 29: pack_q(T2)})
                m.step(dec(mod, [98,18,141,205,119,197])); self.assertEqual(m.zmm[8], model(IDX, T1, T2, 0xFF, 1))
                # dest aliases src1 table (zmm3 holds both index and table1), read before write
                m = machine(mod, k={2: 0xFF}, zmm={3: pack_q(IDX), 17: pack_q(T2)})
                m.step(dec(mod, [98,178,229,74,119,217])); self.assertEqual(m.zmm[3], model(IDX, IDX, T2, 0xFF, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFF}, zmm={2: pack_q(IDX), 3: pack_q(T1), 17: pack_q(T2)})
            m.step(dec(mod, [98,178,229,74,119,209]))
            lanes = [(m.zmm[2] >> (64 * i)) & 0xFFFFFFFFFFFFFFFF for i in range(8)]
            # idx 0->t1[0], 7->t1[7], 8->t2[0], 15->t2[7], 3->t1[3], 12->t2[4], ..f9->t2[1], ..fe->t2[6]
            self.assertEqual(lanes, [0x1000, 0x1007, 0x2000, 0x2007, 0x1003, 0x2004, 0x2001, 0x2006])
            m = machine(mod, k={2: 0}, zmm={2: pack_q(IDX), 3: pack_q(T1), 17: pack_q(T2)})
            m.step(dec(mod, [98,178,229,74,119,209])); self.assertEqual(m.zmm[2], pack_q(IDX))
            m = machine(mod, k={2: 0}, zmm={2: pack_q(IDX), 3: pack_q(T1), 17: pack_q(T2)})
            m.step(dec(mod, [98,178,229,202,119,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0x80}, zmm={2: pack_q(IDX), 3: pack_q(T1), 17: pack_q(T2)})
            m.step(dec(mod, [98,178,229,74,119,209]))
            self.assertEqual((m.zmm[2] >> 448) & 0xFFFFFFFFFFFFFFFF, 0x2006)
            self.assertEqual(m.zmm[2] & ((1 << 448) - 1), pack_q(IDX) & ((1 << 448) - 1))
if __name__ == "__main__": unittest.main()
