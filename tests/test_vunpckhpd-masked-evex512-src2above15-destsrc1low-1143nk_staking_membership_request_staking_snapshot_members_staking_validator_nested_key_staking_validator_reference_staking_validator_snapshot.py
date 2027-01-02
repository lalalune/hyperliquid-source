import struct, sys, unittest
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
    for i, v in enumerate(vals): out |= struct.unpack("<Q", struct.pack("<d", v))[0] << (64 * i)
    return out
def unpack_q(value):
    return list(struct.unpack("<8d", value.to_bytes(64, "little")))
SRC1 = [1.5, -2.25, 4.0, 0.125, -0.5, 1024.0, 3.0, -7.75]
SRC2 = [2.25, 0.25, -1.5, 0.375, 0.5, -24.0, -3.0, 0.75]
SRC2B = [-0.5, 8.0, 1.25, -0.125, 2.5, 16.0, 0.0, 7.0]
OLD = [100.0, -200.0, 300.5, -400.25, 500.0, -600.0, 700.0, -800.0]
def model(src2, src1, old, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append(src1[lane + 1] if lane % 2 == 0 else src2[lane])
        elif z: out.append(0.0)
        else: out.append(old[lane])
    return pack_q(out)
ALL = (1 << 8) - 1
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 177, 229, 74, 21, 209], 2, ('x', 17), 50), ([98, 177, 229, 202, 21, 209], 2, ('x', 17), 58), ([98, 17, 253, 207, 21, 255], 15, ('x', 31), 15), ([98, 177, 133, 73, 21, 192], 0, ('x', 16), 241), ([98, 49, 213, 75, 21, 204], 9, ('x', 20), 83), ([98, 17, 141, 205, 21, 197], 8, ('x', 29), 237), ([98, 177, 245, 78, 21, 251], 7, ('x', 19), 22), ([98, 177, 173, 76, 21, 221], 3, ('x', 21), 164), ([98, 49, 205, 74, 21, 230], 12, ('x', 22), 98), ([98, 177, 237, 73, 21, 201], 1, ('x', 17), 33), ([98, 145, 189, 73, 21, 232], 5, ('x', 24), 129), ([98, 49, 197, 79, 21, 208], 10, ('x', 16), 119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vunpckhpd", ("x", a), b, 8, cc, 6))
                base = [98,177,229,74,21,209]
                bad = []
                for idx, val in [(1,241),(1,161),(1,178),(1,176),(1,179),(1,185),(1,181),(2,101),(2,225),(2,228),(2,230),(2,231),(3,72),(3,10),(3,42),(3,106),(3,90),(3,66),(4,20),(4,22),(4,0),(5,81),(5,145),(5,17)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack_q(OLD), 3: pack_q(SRC1), 17: pack_q(SRC2)})
                    m.step(dec(mod, [98,177,229,74,21,209]))
                    self.assertEqual(m.zmm[2], model(SRC2, SRC1, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC2, SRC1, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack_q(OLD), 3: pack_q(SRC1), 17: pack_q(SRC2)})
                    m.step(dec(mod, [98,177,229,202,21,209]))
                    self.assertEqual(m.zmm[2], model(SRC2, SRC1, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack_q(OLD), 0: pack_q(SRC1), 31: pack_q(SRC2B)})
                m.step(dec(mod, [98,17,253,207,21,255])); self.assertEqual(m.zmm[15], model(SRC2B, SRC1, OLD, ALL, 1))
                m = machine(mod, k={1: 0x55}, zmm={0: pack_q(OLD), 15: pack_q(SRC1), 16: pack_q(SRC2)})
                m.step(dec(mod, [98,177,133,73,21,192])); self.assertEqual(m.zmm[0], model(SRC2, SRC1, OLD, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack_q(OLD), 5: pack_q(SRC1), 20: pack_q(SRC2B)})
                m.step(dec(mod, [98,49,213,75,21,204])); self.assertEqual(m.zmm[9], model(SRC2B, SRC1, OLD, 0xAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack_q(OLD), 14: pack_q(SRC1), 29: pack_q(SRC2)})
                m.step(dec(mod, [98,17,141,205,21,197])); self.assertEqual(m.zmm[8], model(SRC2, SRC1, OLD, ALL, 1))
                # dest aliases first source (zmm3): read before write
                m = machine(mod, k={2: ALL}, zmm={3: pack_q(SRC1), 17: pack_q(SRC2)})
                m.step(dec(mod, [98,177,229,74,21,217])); self.assertEqual(m.zmm[3], model(SRC2, SRC1, SRC1, ALL, 0))
                m = machine(mod, k={2: 0xAA}, zmm={3: pack_q(SRC1), 17: pack_q(SRC2)})
                m.step(dec(mod, [98,177,229,74,21,217])); self.assertEqual(m.zmm[3], model(SRC2, SRC1, SRC1, 0xAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack_q(OLD), 3: pack_q(SRC1), 17: pack_q(SRC2)})
            m.step(dec(mod, [98,177,229,74,21,209]))
            self.assertEqual(unpack_q(m.zmm[2]), [-2.25, 0.25, 0.125, 0.375, 1024.0, -24.0, -7.75, 0.75])
            m = machine(mod, k={2: 0}, zmm={2: pack_q(OLD), 3: pack_q(SRC1), 17: pack_q(SRC2)})
            m.step(dec(mod, [98,177,229,74,21,209])); self.assertEqual(m.zmm[2], pack_q(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack_q(OLD), 3: pack_q(SRC1), 17: pack_q(SRC2)})
            m.step(dec(mod, [98,177,229,202,21,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xAA}, zmm={2: pack_q(OLD), 3: pack_q(SRC1), 17: pack_q(SRC2)})
            m.step(dec(mod, [98,177,229,74,21,209]))
            self.assertEqual(unpack_q(m.zmm[2]), [OLD[0], 0.25, OLD[2], 0.375, OLD[4], -24.0, OLD[6], 0.75])
            m = machine(mod, k={2: 1 << 7}, zmm={2: pack_q(OLD), 3: pack_q(SRC1), 17: pack_q(SRC2)})
            m.step(dec(mod, [98,177,229,74,21,209]))
            self.assertEqual(unpack_q(m.zmm[2]), OLD[:7] + [0.75])
if __name__ == "__main__": unittest.main()
