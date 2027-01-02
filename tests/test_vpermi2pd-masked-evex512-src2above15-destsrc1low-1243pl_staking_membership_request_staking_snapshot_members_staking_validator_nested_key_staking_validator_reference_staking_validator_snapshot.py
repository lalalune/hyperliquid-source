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
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 178, 229, 74, 119, 209], 2, ('x', 17), 50), ([98, 178, 229, 202, 119, 209], 2, ('x', 17), 58), ([98, 18, 253, 207, 119, 255], 15, ('x', 31), 15), ([98, 178, 133, 73, 119, 192], 0, ('x', 16), 241), ([98, 50, 213, 75, 119, 204], 9, ('x', 20), 83), ([98, 18, 141, 205, 119, 197], 8, ('x', 29), 237), ([98, 178, 245, 78, 119, 251], 7, ('x', 19), 22), ([98, 178, 173, 76, 119, 221], 3, ('x', 21), 164), ([98, 50, 205, 74, 119, 230], 12, ('x', 22), 98), ([98, 178, 237, 73, 119, 201], 1, ('x', 17), 33), ([98, 146, 189, 73, 119, 232], 5, ('x', 24), 129), ([98, 50, 197, 79, 119, 208], 10, ('x', 16), 119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermi2pd", ("x", a), b, 4, cc, 6))
                base = [98,178,229,74,119,209]
                bad = []
                for idx, val in [(1,242),(1,162),(1,179),(1,177),(1,176),(2,101),(2,228),(2,230),(2,231),(2,225),(3,72),(3,10),(3,42),(3,106),(3,90),(3,66),(4,118),(4,120),(4,0),(5,81),(5,145),(5,17)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack_q(IDX), 3: pack_q(SRC1), 17: pack_q(SRC2)})
                    m.step(dec(mod, [98,178,229,74,119,209]))
                    self.assertEqual(m.zmm[2], model(SRC2, SRC1, IDX, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC2, SRC1, IDX, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack_q(IDX), 3: pack_q(SRC1), 17: pack_q(SRC2)})
                    m.step(dec(mod, [98,178,229,202,119,209]))
                    self.assertEqual(m.zmm[2], model(SRC2, SRC1, IDX, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack_q(IDX), 0: pack_q(SRC1), 31: pack_q(SRC2B)})
                m.step(dec(mod, [98,18,253,207,119,255])); self.assertEqual(m.zmm[15], model(SRC2B, SRC1, IDX, ALL, 1))
                m = machine(mod, k={1: 0x55}, zmm={0: pack_q(IDX), 15: pack_q(SRC1), 16: pack_q(SRC2)})
                m.step(dec(mod, [98,178,133,73,119,192])); self.assertEqual(m.zmm[0], model(SRC2, SRC1, IDX, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack_q(IDX), 5: pack_q(SRC1), 20: pack_q(SRC2B)})
                m.step(dec(mod, [98,50,213,75,119,204])); self.assertEqual(m.zmm[9], model(SRC2B, SRC1, IDX, 0xAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack_q(IDX), 14: pack_q(SRC1), 29: pack_q(SRC2)})
                m.step(dec(mod, [98,18,141,205,119,197])); self.assertEqual(m.zmm[8], model(SRC2, SRC1, IDX, ALL, 1))
                # dest/index aliases first source (zmm3): read before write
                m = machine(mod, k={2: ALL}, zmm={3: pack_q(IDX), 17: pack_q(SRC2)})
                m.step(dec(mod, [98,178,229,74,119,217])); self.assertEqual(m.zmm[3], model(SRC2, IDX, IDX, ALL, 0))
                m = machine(mod, k={2: 0xAA}, zmm={3: pack_q(IDX), 17: pack_q(SRC2)})
                m.step(dec(mod, [98,178,229,74,119,217])); self.assertEqual(m.zmm[3], model(SRC2, IDX, IDX, 0xAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack_q(IDX), 3: pack_q(SRC1), 17: pack_q(SRC2)})
            m.step(dec(mod, [98,178,229,74,119,209]))
            # index low 4 bits only: 0->A0, 9->B1, 15->B7, 8->B0, ..F3->A3, 7->A7, 16->A0, 31->B7
            self.assertEqual(unpack_q(m.zmm[2]), [0xA0, 0xB1, 0xB7, 0xB0, 0xA3, 0xA7, 0xA0, 0xB7])
            m = machine(mod, k={2: 0}, zmm={2: pack_q(IDX), 3: pack_q(SRC1), 17: pack_q(SRC2)})
            m.step(dec(mod, [98,178,229,74,119,209])); self.assertEqual(m.zmm[2], pack_q(IDX))
            m = machine(mod, k={2: 0}, zmm={2: pack_q(IDX), 3: pack_q(SRC1), 17: pack_q(SRC2)})
            m.step(dec(mod, [98,178,229,202,119,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xAA}, zmm={2: pack_q(IDX), 3: pack_q(SRC1), 17: pack_q(SRC2)})
            m.step(dec(mod, [98,178,229,74,119,209]))
            self.assertEqual(unpack_q(m.zmm[2]), [0, 0xB1, 15, 0xB0, 0xFFFFFFFFFFFFFFF3, 0xA7, 16, 0xB7])
            m = machine(mod, k={2: 1 << 7}, zmm={2: pack_q(IDX), 3: pack_q(SRC1), 17: pack_q(SRC2)})
            m.step(dec(mod, [98,178,229,74,119,209]))
            self.assertEqual(unpack_q(m.zmm[2]), IDX[:7] + [0xB7])
if __name__ == "__main__": unittest.main()
