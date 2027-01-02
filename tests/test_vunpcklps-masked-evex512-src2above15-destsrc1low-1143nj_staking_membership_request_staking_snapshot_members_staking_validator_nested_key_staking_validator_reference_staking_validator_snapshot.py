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
def pack_f(vals):
    out = 0
    for i, v in enumerate(vals): out |= struct.unpack("<I", struct.pack("<f", v))[0] << (32 * i)
    return out
def unpack_f(value):
    return list(struct.unpack("<16f", value.to_bytes(64, "little")))
SRC1 = [float(i + 1) for i in range(16)]
SRC2 = [float(101 + i) for i in range(16)]
SRC2B = [float(301 + i) for i in range(16)]
OLD = [float(201 + i) for i in range(16)]
def model(src2, src1, old, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1:
            chunk, pos = divmod(lane, 4)
            idx = chunk * 4 + (0 if pos < 2 else 1)
            out.append(src1[idx] if pos % 2 == 0 else src2[idx])
        elif z: out.append(0.0)
        else: out.append(old[lane])
    return pack_f(out)
ALL = (1 << 16) - 1
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 177, 100, 74, 20, 209], 2, ('x', 17), 50), ([98, 177, 100, 202, 20, 209], 2, ('x', 17), 58), ([98, 17, 124, 207, 20, 255], 15, ('x', 31), 15), ([98, 177, 4, 73, 20, 192], 0, ('x', 16), 241), ([98, 49, 84, 75, 20, 204], 9, ('x', 20), 83), ([98, 17, 12, 205, 20, 197], 8, ('x', 29), 237), ([98, 177, 116, 78, 20, 251], 7, ('x', 19), 22), ([98, 177, 44, 76, 20, 221], 3, ('x', 21), 164), ([98, 49, 76, 74, 20, 230], 12, ('x', 22), 98), ([98, 177, 108, 73, 20, 201], 1, ('x', 17), 33), ([98, 145, 60, 73, 20, 232], 5, ('x', 24), 129), ([98, 49, 68, 79, 20, 208], 10, ('x', 16), 119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vunpcklps", ("x", a), b, 4, cc, 6))
                base = [98,177,100,74,20,209]
                bad = []
                for idx, val in [(1,241),(1,161),(1,178),(1,176),(1,179),(1,185),(1,181),(2,228),(2,101),(2,102),(2,103),(2,96),(3,72),(3,10),(3,42),(3,106),(3,90),(3,66),(4,19),(4,21),(4,0),(5,81),(5,145),(5,17)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x3C3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack_f(OLD), 3: pack_f(SRC1), 17: pack_f(SRC2)})
                    m.step(dec(mod, [98,177,100,74,20,209]))
                    self.assertEqual(m.zmm[2], model(SRC2, SRC1, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC2, SRC1, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack_f(OLD), 3: pack_f(SRC1), 17: pack_f(SRC2)})
                    m.step(dec(mod, [98,177,100,202,20,209]))
                    self.assertEqual(m.zmm[2], model(SRC2, SRC1, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack_f(OLD), 0: pack_f(SRC1), 31: pack_f(SRC2B)})
                m.step(dec(mod, [98,17,124,207,20,255])); self.assertEqual(m.zmm[15], model(SRC2B, SRC1, OLD, ALL, 1))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack_f(OLD), 15: pack_f(SRC1), 16: pack_f(SRC2)})
                m.step(dec(mod, [98,177,4,73,20,192])); self.assertEqual(m.zmm[0], model(SRC2, SRC1, OLD, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack_f(OLD), 5: pack_f(SRC1), 20: pack_f(SRC2B)})
                m.step(dec(mod, [98,49,84,75,20,204])); self.assertEqual(m.zmm[9], model(SRC2B, SRC1, OLD, 0xAAAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack_f(OLD), 14: pack_f(SRC1), 29: pack_f(SRC2)})
                m.step(dec(mod, [98,17,12,205,20,197])); self.assertEqual(m.zmm[8], model(SRC2, SRC1, OLD, ALL, 1))
                # dest aliases first source (zmm3): read before write
                m = machine(mod, k={2: ALL}, zmm={3: pack_f(SRC1), 17: pack_f(SRC2)})
                m.step(dec(mod, [98,177,100,74,20,217])); self.assertEqual(m.zmm[3], model(SRC2, SRC1, SRC1, ALL, 0))
                m = machine(mod, k={2: 0xAAAA}, zmm={3: pack_f(SRC1), 17: pack_f(SRC2)})
                m.step(dec(mod, [98,177,100,74,20,217])); self.assertEqual(m.zmm[3], model(SRC2, SRC1, SRC1, 0xAAAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack_f(OLD), 3: pack_f(SRC1), 17: pack_f(SRC2)})
            m.step(dec(mod, [98,177,100,74,20,209]))
            self.assertEqual(unpack_f(m.zmm[2]), [1.0, 101.0, 2.0, 102.0, 5.0, 105.0, 6.0, 106.0, 9.0, 109.0, 10.0, 110.0, 13.0, 113.0, 14.0, 114.0])
            m = machine(mod, k={2: 0}, zmm={2: pack_f(OLD), 3: pack_f(SRC1), 17: pack_f(SRC2)})
            m.step(dec(mod, [98,177,100,74,20,209])); self.assertEqual(m.zmm[2], pack_f(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack_f(OLD), 3: pack_f(SRC1), 17: pack_f(SRC2)})
            m.step(dec(mod, [98,177,100,202,20,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xAAAA}, zmm={2: pack_f(OLD), 3: pack_f(SRC1), 17: pack_f(SRC2)})
            m.step(dec(mod, [98,177,100,74,20,209]))
            self.assertEqual(unpack_f(m.zmm[2]), [201.0, 101.0, 203.0, 102.0, 205.0, 105.0, 207.0, 106.0, 209.0, 109.0, 211.0, 110.0, 213.0, 113.0, 215.0, 114.0])
            m = machine(mod, k={2: 1 << 15}, zmm={2: pack_f(OLD), 3: pack_f(SRC1), 17: pack_f(SRC2)})
            m.step(dec(mod, [98,177,100,74,20,209]))
            self.assertEqual(unpack_f(m.zmm[2]), OLD[:15] + [114.0])
if __name__ == "__main__": unittest.main()
