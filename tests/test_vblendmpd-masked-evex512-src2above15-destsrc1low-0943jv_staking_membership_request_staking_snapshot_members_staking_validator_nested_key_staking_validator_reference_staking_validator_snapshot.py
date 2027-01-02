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
def pack_qwords(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out
SRC2 = [0x0123456789ABCDEF, 0xFEDCBA9876543210, 0x8000000000000000, 0x7FFFFFFFFFFFFFFF, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, 0x00000000FFFFFFFF, 0xFFFFFFFF00000000]
SRC2B = [0x1111111111111111 * i for i in range(1, 9)]
OLD = [0xDEADBEEF00000000 + i for i in range(8)]
SRC1 = [0, 1, 0xFFFFFFFFFFFFFFFF, 0x8000000000000001, 0x0123456789ABCDEF, 0xFF00FF00FF00FF00, 0x00FF00FF00FF00FF, 0x1234567890ABCDEF]
def model(src2, src1, old, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append(src2[lane])
        elif z: out.append(0)
        else: out.append(src1[lane])
    return pack_qwords(out)
ALL = 0xFF
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 178, 229, 74, 101, 209], 2, ('x', 17), 50), ([98, 178, 229, 202, 101, 209], 2, ('x', 17), 58), ([98, 18, 253, 207, 101, 255], 15, ('x', 31), 15), ([98, 178, 133, 73, 101, 192], 0, ('x', 16), 241), ([98, 50, 213, 75, 101, 204], 9, ('x', 20), 83), ([98, 18, 141, 205, 101, 197], 8, ('x', 29), 237), ([98, 178, 245, 78, 101, 251], 7, ('x', 19), 22), ([98, 178, 173, 76, 101, 221], 3, ('x', 21), 164), ([98, 50, 205, 74, 101, 230], 12, ('x', 22), 98), ([98, 178, 237, 73, 101, 201], 1, ('x', 17), 33), ([98, 146, 189, 73, 101, 232], 5, ('x', 24), 129), ([98, 50, 197, 79, 101, 208], 10, ('x', 16), 119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vblendmpd", ("x", a), b, 8, cc, 6))
                base = [98,178,229,74,101,209]
                bad = []
                for idx, val in [(1,242),(1,177),(1,179),(1,162),(1,182),(2,101),(2,225),(2,228),(2,230),(2,231),(3,10),(3,42),(3,106),(3,90),(3,66),(3,72),(4,102),(4,103),(4,0),(5,81),(5,145),(5,17)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x5A]:
                    m = machine(mod, k={2: mask}, zmm={2: pack_qwords(OLD), 3: pack_qwords(SRC1), 17: pack_qwords(SRC2)})
                    m.step(dec(mod, [98,178,229,74,101,209]))
                    self.assertEqual(m.zmm[2], model(SRC2, SRC1, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC2, SRC1, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack_qwords(OLD), 3: pack_qwords(SRC1), 17: pack_qwords(SRC2)})
                    m.step(dec(mod, [98,178,229,202,101,209]))
                    self.assertEqual(m.zmm[2], model(SRC2, SRC1, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack_qwords(OLD), 0: pack_qwords(SRC1), 31: pack_qwords(SRC2B)})
                m.step(dec(mod, [98,18,253,207,101,255])); self.assertEqual(m.zmm[15], model(SRC2B, SRC1, OLD, ALL, 1))
                m = machine(mod, k={1: 0x55}, zmm={0: pack_qwords(OLD), 15: pack_qwords(SRC1), 16: pack_qwords(SRC2)})
                m.step(dec(mod, [98,178,133,73,101,192])); self.assertEqual(m.zmm[0], model(SRC2, SRC1, OLD, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack_qwords(OLD), 5: pack_qwords(SRC1), 20: pack_qwords(SRC2B)})
                m.step(dec(mod, [98,50,213,75,101,204])); self.assertEqual(m.zmm[9], model(SRC2B, SRC1, OLD, 0xAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack_qwords(OLD), 14: pack_qwords(SRC1), 29: pack_qwords(SRC2)})
                m.step(dec(mod, [98,18,141,205,101,197])); self.assertEqual(m.zmm[8], model(SRC2, SRC1, OLD, ALL, 1))
                # dest aliases first source (zmm3): read before write
                m = machine(mod, k={2: ALL}, zmm={3: pack_qwords(SRC1), 17: pack_qwords(SRC2)})
                m.step(dec(mod, [98,178,229,74,101,217])); self.assertEqual(m.zmm[3], model(SRC2, SRC1, SRC1, ALL, 0))
                m = machine(mod, k={2: 0xAA}, zmm={3: pack_qwords(SRC1), 17: pack_qwords(SRC2)})
                m.step(dec(mod, [98,178,229,74,101,217])); self.assertEqual(m.zmm[3], model(SRC2, SRC1, SRC1, 0xAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack_qwords(OLD), 3: pack_qwords(SRC1), 17: pack_qwords(SRC2)})
            m.step(dec(mod, [98,178,229,74,101,209])); self.assertEqual(m.zmm[2], pack_qwords(SRC2))
            m = machine(mod, k={2: 0}, zmm={2: pack_qwords(OLD), 3: pack_qwords(SRC1), 17: pack_qwords(SRC2)})
            m.step(dec(mod, [98,178,229,74,101,209])); self.assertEqual(m.zmm[2], pack_qwords(SRC1))
            m = machine(mod, k={2: 0}, zmm={2: pack_qwords(OLD), 3: pack_qwords(SRC1), 17: pack_qwords(SRC2)})
            m.step(dec(mod, [98,178,229,202,101,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xAA}, zmm={2: pack_qwords(OLD), 3: pack_qwords(SRC1), 17: pack_qwords(SRC2)})
            m.step(dec(mod, [98,178,229,74,101,209]))
            lanes = [(m.zmm[2] >> (64 * i)) & 0xFFFFFFFFFFFFFFFF for i in range(8)]
            self.assertEqual(lanes, [SRC1[0], SRC2[1], SRC1[2], SRC2[3], SRC1[4], SRC2[5], SRC1[6], SRC2[7]])
            m = machine(mod, k={2: 1 << 7}, zmm={2: pack_qwords(OLD), 3: pack_qwords(SRC1), 17: pack_qwords(SRC2)})
            m.step(dec(mod, [98,178,229,74,101,209]))
            self.assertEqual((m.zmm[2] >> 448) & 0xFFFFFFFFFFFFFFFF, SRC2[7])
            self.assertEqual(m.zmm[2] & ((1 << 448) - 1), pack_qwords(SRC1) & ((1 << 448) - 1))
if __name__ == "__main__": unittest.main()
