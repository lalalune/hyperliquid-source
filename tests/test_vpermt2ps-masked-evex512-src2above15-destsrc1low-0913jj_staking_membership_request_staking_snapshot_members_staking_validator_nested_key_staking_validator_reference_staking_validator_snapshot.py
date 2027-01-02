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
def pack_dwords(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
IDX = [0, 1, 15, 16, 17, 31, 2, 18, 0xFFFFFFF0, 0x20, 7, 23, 8, 24, 30, 14]
IDX2 = [31, 30, 29, 28, 27, 26, 25, 24, 23, 22, 21, 20, 19, 18, 17, 16]
A = [0xA0000000 + i for i in range(16)]
A2 = [0xC0000000 + 3 * i for i in range(16)]
B = [0xB0000000 + i for i in range(16)]
def model(t1, idx, t2, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1:
            sel = idx[lane] & 31
            out.append(t2[sel & 15] if sel & 16 else t1[sel & 15])
        elif z: out.append(0)
        else: out.append(t1[lane] & 0xFFFFFFFF)
    return pack_dwords(out)
ALL = (1 << 16) - 1
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 178, 101, 74, 127, 209], 2, ('x', 17), 50), ([98, 178, 101, 202, 127, 209], 2, ('x', 17), 58), ([98, 18, 125, 207, 127, 255], 15, ('x', 31), 15), ([98, 178, 5, 73, 127, 192], 0, ('x', 16), 241), ([98, 50, 85, 75, 127, 204], 9, ('x', 20), 83), ([98, 18, 13, 205, 127, 197], 8, ('x', 29), 237), ([98, 178, 117, 78, 127, 251], 7, ('x', 19), 22), ([98, 178, 45, 76, 127, 221], 3, ('x', 21), 164), ([98, 50, 77, 74, 127, 230], 12, ('x', 22), 98), ([98, 178, 109, 73, 127, 201], 1, ('x', 17), 33), ([98, 146, 61, 73, 127, 232], 5, ('x', 24), 129), ([98, 50, 69, 79, 127, 208], 10, ('x', 16), 119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermt2ps", ("x", a), b, 16, cc, 6))
                base = [98,178,101,74,127,209]
                bad = []
                for idx, val in [(1,242),(1,162),(1,177),(1,179),(1,176),(1,186),(1,182),(2,229),(2,97),(2,100),(2,102),(2,103),(3,72),(3,10),(3,42),(3,106),(3,90),(3,66),(4,126),(4,120),(4,0),(5,17),(5,81),(5,145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, (1 << 15) | 1, 0xFF, 0xFF00, 0x0F0F]:
                    m = machine(mod, k={2: mask}, zmm={2: pack_dwords(A), 3: pack_dwords(IDX), 17: pack_dwords(B)})
                    m.step(dec(mod, [98,178,101,74,127,209]))
                    self.assertEqual(m.zmm[2], model(A, IDX, B, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(A, IDX, B, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack_dwords(A), 3: pack_dwords(IDX), 17: pack_dwords(B)})
                    m.step(dec(mod, [98,178,101,202,127,209]))
                    self.assertEqual(m.zmm[2], model(A, IDX, B, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack_dwords(A2), 0: pack_dwords(IDX2), 31: pack_dwords(B)})
                m.step(dec(mod, [98,18,125,207,127,255])); self.assertEqual(m.zmm[15], model(A2, IDX2, B, ALL, 1))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack_dwords(A), 15: pack_dwords(IDX), 16: pack_dwords(B)})
                m.step(dec(mod, [98,178,5,73,127,192])); self.assertEqual(m.zmm[0], model(A, IDX, B, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack_dwords(A2), 5: pack_dwords(IDX), 20: pack_dwords(B)})
                m.step(dec(mod, [98,50,85,75,127,204])); self.assertEqual(m.zmm[9], model(A2, IDX, B, 0xAAAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack_dwords(A), 14: pack_dwords(IDX2), 29: pack_dwords(B)})
                m.step(dec(mod, [98,18,13,205,127,197])); self.assertEqual(m.zmm[8], model(A, IDX2, B, ALL, 1))
                # dest aliases index source (zmm3 holds both table1 and index), read before write
                m = machine(mod, k={2: ALL}, zmm={3: pack_dwords(IDX), 17: pack_dwords(B)})
                m.step(dec(mod, [98,178,101,74,127,217])); self.assertEqual(m.zmm[3], model(IDX, IDX, B, ALL, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack_dwords(A), 3: pack_dwords(IDX), 17: pack_dwords(B)})
            m.step(dec(mod, [98,178,101,74,127,209]))
            lanes = [(m.zmm[2] >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
            # bit4 table select, low4 entry; high index bits ignored (0xFFFFFFF0 -> table2[0], 0x20 -> table1[0]); dest input A is table1
            self.assertEqual(lanes[:10], [0xA0000000, 0xA0000001, 0xA000000F, 0xB0000000, 0xB0000001, 0xB000000F, 0xA0000002, 0xB0000002, 0xB0000000, 0xA0000000])
            m = machine(mod, k={2: 0}, zmm={2: pack_dwords(A), 3: pack_dwords(IDX), 17: pack_dwords(B)})
            m.step(dec(mod, [98,178,101,74,127,209])); self.assertEqual(m.zmm[2], pack_dwords(A))
            m = machine(mod, k={2: 0}, zmm={2: pack_dwords(A), 3: pack_dwords(IDX), 17: pack_dwords(B)})
            m.step(dec(mod, [98,178,101,202,127,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 15}, zmm={2: pack_dwords(A), 3: pack_dwords(IDX), 17: pack_dwords(B)})
            m.step(dec(mod, [98,178,101,74,127,209]))
            self.assertEqual((m.zmm[2] >> 480) & 0xFFFFFFFF, 0xA000000E)
            self.assertEqual(m.zmm[2] & ((1 << 480) - 1), pack_dwords(A) & ((1 << 480) - 1))
if __name__ == "__main__": unittest.main()
