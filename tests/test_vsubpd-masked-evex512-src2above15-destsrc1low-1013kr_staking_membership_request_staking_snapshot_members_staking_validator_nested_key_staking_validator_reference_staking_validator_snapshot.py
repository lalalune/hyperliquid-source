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
def pack(vals):
    return int.from_bytes(struct.pack("<8d", *vals), "little")
SRC1 = [10.5, -3.25, 0.0, 1.5, 100.25, -0.5, 7.75, 1234.5]
SRC2 = [0.5, 1.25, 2.5, -1.5, 0.25, 0.5, -7.75, 234.5]
SRC2B = [10.5, -4.5, 0.0, 3.0, 200.5, -1.0, 7.75, 1234.5]
OLD = [9.0, 8.5, -7.25, 6.0, 5.5, -4.0, 3.25, 2.0]
def model(src1, src2, old, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append(src1[lane] - src2[lane])
        elif z: out.append(0.0)
        else: out.append(old[lane])
    return pack(out)
ALL = 0xFF
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 177, 229, 74, 92, 209], 2, 17, 50), ([98, 177, 229, 202, 92, 209], 2, 17, 58), ([98, 17, 253, 207, 92, 255], 15, 31, 15), ([98, 177, 133, 73, 92, 192], 0, 16, 241), ([98, 49, 213, 75, 92, 204], 9, 20, 83), ([98, 17, 141, 205, 92, 197], 8, 29, 237), ([98, 177, 245, 78, 92, 251], 7, 19, 22), ([98, 177, 173, 76, 92, 221], 3, 21, 164), ([98, 49, 205, 74, 92, 230], 12, 22, 98), ([98, 177, 237, 73, 92, 201], 1, 17, 33), ([98, 145, 189, 73, 92, 232], 5, 24, 129), ([98, 49, 197, 79, 92, 208], 10, 16, 119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vsubpd", ("x", a), ("x", b), 8, cc, 6))
                base = [98,177,229,74,92,209]
                bad = []
                for idx, val in [(1,241),(1,161),(1,178),(1,176),(1,179),(2,101),(2,225),(2,228),(2,230),(2,231),(3,10),(3,42),(3,106),(3,90),(3,66),(3,72),(4,91),(4,0),(4,255),(5,81),(5,145),(5,17)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(SRC1), 17: pack(SRC2)})
                    m.step(dec(mod, [98,177,229,74,92,209]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(SRC1), 17: pack(SRC2)})
                    m.step(dec(mod, [98,177,229,202,92,209]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack(OLD), 0: pack(SRC1), 31: pack(SRC2B)})
                m.step(dec(mod, [98,17,253,207,92,255])); self.assertEqual(m.zmm[15], model(SRC1, SRC2B, OLD, ALL, 1))
                m = machine(mod, k={1: 0x55}, zmm={0: pack(OLD), 15: pack(SRC1), 16: pack(SRC2)})
                m.step(dec(mod, [98,177,133,73,92,192])); self.assertEqual(m.zmm[0], model(SRC1, SRC2, OLD, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack(OLD), 5: pack(SRC1), 20: pack(SRC2B)})
                m.step(dec(mod, [98,49,213,75,92,204])); self.assertEqual(m.zmm[9], model(SRC1, SRC2B, OLD, 0xAA, 0))
                # dest aliases first source (zmm3): read before write
                m = machine(mod, k={2: ALL}, zmm={3: pack(SRC1), 17: pack(SRC2)})
                m.step(dec(mod, [98,177,229,74,92,217])); self.assertEqual(m.zmm[3], model(SRC1, SRC2, SRC1, ALL, 0))
                m = machine(mod, k={2: 0xAA}, zmm={3: pack(SRC1), 17: pack(SRC2)})
                m.step(dec(mod, [98,177,229,74,92,217])); self.assertEqual(m.zmm[3], model(SRC1, SRC2, SRC1, 0xAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack(OLD), 3: pack(SRC1), 17: pack(SRC2)})
            m.step(dec(mod, [98,177,229,74,92,209]))
            self.assertEqual(struct.unpack("<8d", m.zmm[2].to_bytes(64, "little")), (10.0, -4.5, -2.5, 3.0, 100.0, -1.0, 15.5, 1000.0))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(SRC1), 17: pack(SRC2)})
            m.step(dec(mod, [98,177,229,74,92,209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(SRC1), 17: pack(SRC2)})
            m.step(dec(mod, [98,177,229,202,92,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xAA}, zmm={2: pack(OLD), 3: pack(SRC1), 17: pack(SRC2)})
            m.step(dec(mod, [98,177,229,74,92,209]))
            lanes = struct.unpack("<8d", m.zmm[2].to_bytes(64, "little"))
            self.assertEqual(lanes, (OLD[0], -4.5, OLD[2], 3.0, OLD[4], -1.0, OLD[6], 1000.0))
            m = machine(mod, k={2: 1 << 7}, zmm={2: pack(OLD), 3: pack(SRC1), 17: pack(SRC2)})
            m.step(dec(mod, [98,177,229,74,92,209]))
            lanes = struct.unpack("<8d", m.zmm[2].to_bytes(64, "little"))
            self.assertEqual(lanes[7], 1000.0); self.assertEqual(lanes[:7], tuple(OLD[:7]))
if __name__ == "__main__": unittest.main()
