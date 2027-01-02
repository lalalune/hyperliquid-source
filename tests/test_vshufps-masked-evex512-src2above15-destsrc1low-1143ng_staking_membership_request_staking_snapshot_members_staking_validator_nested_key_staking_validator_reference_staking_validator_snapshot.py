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
SRC1 = [i + 0.5 for i in range(16)]
SRC2 = [100.5 + i for i in range(16)]
SRC2B = [200.25 + i for i in range(16)]
OLD = [-1000.5 - i for i in range(16)]
def model(src2, src1, old, mask, z, imm):
    shuffled = [0] * 16
    for chunk in range(4):
        base = 4 * chunk
        shuffled[base] = src1[base + (imm & 3)]
        shuffled[base + 1] = src1[base + (imm >> 2 & 3)]
        shuffled[base + 2] = src2[base + (imm >> 4 & 3)]
        shuffled[base + 3] = src2[base + (imm >> 6 & 3)]
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append(shuffled[lane])
        elif z: out.append(0.0)
        else: out.append(old[lane])
    return pack_f(out)
ALL = (1 << 16) - 1
class MaskedReg512Src2Above15DestSrc1LowImm8(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 177, 100, 74, 198, 209, 27], 2, 17, 6962), ([98, 177, 100, 202, 198, 209, 27], 2, 17, 6970), ([98, 17, 124, 207, 198, 255, 228], 15, 31, 58383), ([98, 177, 4, 73, 198, 192, 0], 0, 16, 241), ([98, 49, 84, 75, 198, 204, 78], 9, 20, 20051), ([98, 17, 12, 205, 198, 197, 255], 8, 29, 65517), ([98, 177, 116, 78, 198, 251, 27], 7, 19, 6934), ([98, 177, 44, 76, 198, 221, 177], 3, 21, 45476), ([98, 49, 76, 74, 198, 230, 39], 12, 22, 10082), ([98, 177, 108, 73, 198, 201, 228], 1, 17, 58401), ([98, 145, 60, 73, 198, 232, 0], 5, 24, 129), ([98, 49, 68, 79, 198, 208, 255], 10, 16, 65399), ([98, 17, 4, 201, 198, 255, 147], 15, 31, 37881), ([98, 177, 124, 79, 198, 199, 108], 0, 23, 27655)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vshufps", ("x", a), ("x", b), 4, cc, 7))
                base = [98,177,100,74,198,209,27]
                bad = []
                for idx, val in [(1,241),(1,161),(1,178),(1,176),(1,179),(1,185),(1,181),(2,228),(2,101),(2,102),(2,103),(2,96),(3,72),(3,10),(3,42),(3,106),(3,90),(3,66),(4,197),(4,199),(4,0),(5,81),(5,145),(5,17)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x3C3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack_f(OLD), 3: pack_f(SRC1), 17: pack_f(SRC2)})
                    m.step(dec(mod, [98,177,100,74,198,209,27]))
                    self.assertEqual(m.zmm[2], model(SRC2, SRC1, OLD, mask, 0, 0x1B), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC2, SRC1, OLD, mask, 0, 0x1B) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack_f(OLD), 3: pack_f(SRC1), 17: pack_f(SRC2)})
                    m.step(dec(mod, [98,177,100,202,198,209,27]))
                    self.assertEqual(m.zmm[2], model(SRC2, SRC1, OLD, mask, 1, 0x1B), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack_f(OLD), 0: pack_f(SRC1), 31: pack_f(SRC2B)})
                m.step(dec(mod, [98,17,124,207,198,255,228])); self.assertEqual(m.zmm[15], model(SRC2B, SRC1, OLD, ALL, 1, 0xE4))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack_f(OLD), 15: pack_f(SRC1), 16: pack_f(SRC2)})
                m.step(dec(mod, [98,177,4,73,198,192,0])); self.assertEqual(m.zmm[0], model(SRC2, SRC1, OLD, 0x5555, 0, 0x00))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack_f(OLD), 5: pack_f(SRC1), 20: pack_f(SRC2B)})
                m.step(dec(mod, [98,49,84,75,198,204,78])); self.assertEqual(m.zmm[9], model(SRC2B, SRC1, OLD, 0xAAAA, 0, 0x4E))
                m = machine(mod, k={5: ALL}, zmm={8: pack_f(OLD), 14: pack_f(SRC1), 29: pack_f(SRC2)})
                m.step(dec(mod, [98,17,12,205,198,197,255])); self.assertEqual(m.zmm[8], model(SRC2, SRC1, OLD, ALL, 1, 0xFF))
                # dest aliases first source (zmm3): read before write
                m = machine(mod, k={2: ALL}, zmm={3: pack_f(SRC1), 17: pack_f(SRC2)})
                m.step(dec(mod, [98,177,100,74,198,217,27])); self.assertEqual(m.zmm[3], model(SRC2, SRC1, SRC1, ALL, 0, 0x1B))
                m = machine(mod, k={2: 0xAAAA}, zmm={3: pack_f(SRC1), 17: pack_f(SRC2)})
                m.step(dec(mod, [98,177,100,74,198,217,27])); self.assertEqual(m.zmm[3], model(SRC2, SRC1, SRC1, 0xAAAA, 0, 0x1B))
    def test_anchors(self):
        for mod in MODULES:
            # imm8=0x1B per 128-bit chunk: src1[3], src1[2], src2[1], src2[0]
            m = machine(mod, k={2: ALL}, zmm={2: pack_f(OLD), 3: pack_f(SRC1), 17: pack_f(SRC2)})
            m.step(dec(mod, [98,177,100,74,198,209,27]))
            self.assertEqual(unpack_f(m.zmm[2]), [3.5, 2.5, 101.5, 100.5, 7.5, 6.5, 105.5, 104.5, 11.5, 10.5, 109.5, 108.5, 15.5, 14.5, 113.5, 112.5])
            m = machine(mod, k={2: 0}, zmm={2: pack_f(OLD), 3: pack_f(SRC1), 17: pack_f(SRC2)})
            m.step(dec(mod, [98,177,100,74,198,209,27])); self.assertEqual(m.zmm[2], pack_f(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack_f(OLD), 3: pack_f(SRC1), 17: pack_f(SRC2)})
            m.step(dec(mod, [98,177,100,202,198,209,27])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xAAAA}, zmm={2: pack_f(OLD), 3: pack_f(SRC1), 17: pack_f(SRC2)})
            m.step(dec(mod, [98,177,100,74,198,209,27]))
            exp = model(SRC2, SRC1, OLD, 0xAAAA, 0, 0x1B)
            self.assertEqual(m.zmm[2], exp)
            self.assertEqual(unpack_f(m.zmm[2])[0], OLD[0])
            self.assertEqual(unpack_f(m.zmm[2])[1], 2.5)
            m = machine(mod, k={2: 1 << 15}, zmm={2: pack_f(OLD), 3: pack_f(SRC1), 17: pack_f(SRC2)})
            m.step(dec(mod, [98,177,100,74,198,209,27]))
            self.assertEqual(unpack_f(m.zmm[2]), OLD[:15] + [112.5])
if __name__ == "__main__": unittest.main()
