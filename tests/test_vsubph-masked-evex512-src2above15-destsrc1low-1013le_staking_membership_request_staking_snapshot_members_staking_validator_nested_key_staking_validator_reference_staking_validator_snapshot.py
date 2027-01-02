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
def pack_words(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
SRC1 = [0x3C00, 0x4000, 0x0000, 0x8000, 0x7C00, 0xFC00, 0x7E00, 0x0001, 0x03FF, 0x0400, 0x7BFF, 0x3555, 0xBC00, 0x3E00, 0x0002, 0x8001] + [(i * 0x1D01 + 0x2407) & 0xFFFF for i in range(16)]
SRC2 = [0x3800, 0x4000, 0x8000, 0x0000, 0x7C00, 0x7C00, 0x3C00, 0x0001, 0x0001, 0x0400, 0xFBFF, 0x3555, 0x3C00, 0x3800, 0x8001, 0x0001] + [(i * 0x1301 + 0x2C03) & 0xFFFF for i in range(16)]
SRC2B = [(0x7B00 - i * 0x0B01) & 0xFFFF for i in range(32)]
OLD = [(i * 0x0501 + 7) & 0xFFFF for i in range(32)]
def half_sub(a_bits, b_bits):
    a_val = struct.unpack("<e", struct.pack("<H", a_bits))[0]
    b_val = struct.unpack("<e", struct.pack("<H", b_bits))[0]
    diff = a_val - b_val
    if diff != diff: return 0x7E00
    if diff >= 65520: return 0x7C00
    if diff <= -65520: return 0xFC00
    return struct.unpack("<H", struct.pack("<e", diff))[0]
def model(src1, src2, old, mask, z):
    out = []
    for lane in range(32):
        if mask >> lane & 1: out.append(half_sub(src1[lane], src2[lane]))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack_words(out)
ALL = (1 << 32) - 1
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 181, 100, 74, 92, 209], 2, ('x', 17), 50), ([98, 181, 100, 202, 92, 209], 2, ('x', 17), 58), ([98, 21, 124, 207, 92, 255], 15, ('x', 31), 15), ([98, 181, 4, 73, 92, 192], 0, ('x', 16), 241), ([98, 53, 84, 75, 92, 204], 9, ('x', 20), 83), ([98, 21, 12, 205, 92, 197], 8, ('x', 29), 237), ([98, 181, 116, 78, 92, 251], 7, ('x', 19), 22), ([98, 181, 44, 76, 92, 221], 3, ('x', 21), 164), ([98, 53, 76, 74, 92, 230], 12, ('x', 22), 98), ([98, 181, 108, 73, 92, 201], 1, ('x', 17), 33), ([98, 149, 60, 73, 92, 232], 5, ('x', 24), 129), ([98, 53, 68, 79, 92, 208], 10, ('x', 16), 119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vsubph", ("x", a), b, 2, cc, 6))
                base = [98,181,100,74,92,209]
                bad = []
                for idx, val in [(1,245),(1,165),(1,182),(1,180),(1,183),(1,189),(1,177),(2,228),(2,96),(2,101),(2,102),(2,103),(3,10),(3,42),(3,106),(3,90),(3,66),(3,72),(4,93),(4,91),(4,88),(4,0),(5,81),(5,145),(5,17)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAAAAAA, 0x55555555, (1 << 31) | 1, 0xFF, 0xFF << 24, 0xFF00FF00]:
                    m = machine(mod, k={2: mask}, zmm={2: pack_words(OLD), 3: pack_words(SRC1), 17: pack_words(SRC2)})
                    m.step(dec(mod, [98,181,100,74,92,209]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack_words(OLD), 3: pack_words(SRC1), 17: pack_words(SRC2)})
                    m.step(dec(mod, [98,181,100,202,92,209]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack_words(OLD), 0: pack_words(SRC1), 31: pack_words(SRC2B)})
                m.step(dec(mod, [98,21,124,207,92,255])); self.assertEqual(m.zmm[15], model(SRC1, SRC2B, OLD, ALL, 1))
                m = machine(mod, k={1: 0x55555555}, zmm={0: pack_words(OLD), 15: pack_words(SRC1), 16: pack_words(SRC2)})
                m.step(dec(mod, [98,181,4,73,92,192])); self.assertEqual(m.zmm[0], model(SRC1, SRC2, OLD, 0x55555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAA}, zmm={9: pack_words(OLD), 5: pack_words(SRC1), 20: pack_words(SRC2B)})
                m.step(dec(mod, [98,53,84,75,92,204])); self.assertEqual(m.zmm[9], model(SRC1, SRC2B, OLD, 0xAAAAAAAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack_words(OLD), 14: pack_words(SRC1), 29: pack_words(SRC2)})
                m.step(dec(mod, [98,21,12,205,92,197])); self.assertEqual(m.zmm[8], model(SRC1, SRC2, OLD, ALL, 1))
                # dest aliases first source (zmm3): read before write
                m = machine(mod, k={2: 0xAAAAAAAA}, zmm={3: pack_words(SRC1), 17: pack_words(SRC2)})
                m.step(dec(mod, [98,181,100,74,92,217])); self.assertEqual(m.zmm[3], model(SRC1, SRC2, SRC1, 0xAAAAAAAA, 0))
                m = machine(mod, k={2: ALL}, zmm={3: pack_words(SRC1), 17: pack_words(SRC2)})
                m.step(dec(mod, [98,181,100,74,92,217])); self.assertEqual(m.zmm[3], model(SRC1, SRC2, SRC1, ALL, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack_words(OLD), 3: pack_words(SRC1), 17: pack_words(SRC2)})
            m.step(dec(mod, [98,181,100,74,92,209]))
            lanes = [(m.zmm[2] >> (16 * i)) & 0xFFFF for i in range(32)]
            # 1-.5=.5, 2-2=+0, 0-(-0)=+0, -0-0=-0, inf-inf=NaN,
            # -inf-inf=-inf, NaN-1=NaN, sub-sub=0, maxsub-minsub,
            # minnormal-minnormal=0, max-(-max)=inf, x-x=0,
            # -1-1=-2, 1.5-.5=1, 2minsub-(-minsub)=3minsub,
            # -minsub-minsub=-2minsub
            self.assertEqual(lanes[:16], [0x3800, 0x0000, 0x0000, 0x8000, 0x7E00, 0xFC00, 0x7E00, 0x0000, 0x03FE, 0x0000, 0x7C00, 0x0000, 0xC000, 0x3C00, 0x0003, 0x8002])
            m = machine(mod, k={2: 0}, zmm={2: pack_words(OLD), 3: pack_words(SRC1), 17: pack_words(SRC2)})
            m.step(dec(mod, [98,181,100,74,92,209])); self.assertEqual(m.zmm[2], pack_words(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack_words(OLD), 3: pack_words(SRC1), 17: pack_words(SRC2)})
            m.step(dec(mod, [98,181,100,202,92,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 31}, zmm={2: pack_words(OLD), 3: pack_words(SRC1), 17: pack_words(SRC2)})
            m.step(dec(mod, [98,181,100,74,92,209]))
            self.assertEqual((m.zmm[2] >> 496) & 0xFFFF, half_sub(SRC1[31], SRC2[31]))
            self.assertEqual(m.zmm[2] & ((1 << 496) - 1), pack_words(OLD) & ((1 << 496) - 1))
if __name__ == "__main__": unittest.main()
