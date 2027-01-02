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
def half(v):
    try: return struct.unpack("<H", struct.pack("<e", v))[0]
    except OverflowError: return 0x7C00 | (0x8000 if v < 0 else 0)
def pack_halves(vals): return pack_words([half(v) for v in vals])
SRC1 = [0.0, 1.0, -1.0, 1.5, 2.25, -3.5, 0.5, 0.25, 1024.0, -1024.0, 65504.0, 0.00006103515625, 3.0, -0.0, 100.0, -100.0] + [i * 0.5 - 4.0 for i in range(16)]
SRC2 = [1.0, 2.0, 1.0, -1.5, 0.75, 3.5, -0.5, 0.25, -1024.0, 1024.0, 1.0, 0.00006103515625, -3.0, 0.0, -100.0, 100.0] + [i * 0.25 for i in range(16)]
SRC2B = [float(i - 16) * 0.5 for i in range(32)]
OLD = [(i * 0x0501 + 7) & 0xFFFF for i in range(32)]
def model(src1, src2, old, mask, z):
    out = []
    for lane in range(32):
        if mask >> lane & 1:
            a, b = src1[lane], src2[lane]
            out.append(half(b) if (a < b or a != a or b != b) else half(a))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack_words(out)
ALL = (1 << 32) - 1
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 181, 100, 74, 95, 209], 2, ('x', 17), 50), ([98, 181, 100, 202, 95, 209], 2, ('x', 17), 58), ([98, 21, 124, 207, 95, 255], 15, ('x', 31), 15), ([98, 181, 4, 73, 95, 192], 0, ('x', 16), 241), ([98, 53, 84, 75, 95, 204], 9, ('x', 20), 83), ([98, 21, 12, 205, 95, 197], 8, ('x', 29), 237), ([98, 181, 116, 78, 95, 251], 7, ('x', 19), 22), ([98, 181, 44, 76, 95, 221], 3, ('x', 21), 164), ([98, 53, 76, 74, 95, 230], 12, ('x', 22), 98), ([98, 181, 108, 73, 95, 201], 1, ('x', 17), 33), ([98, 149, 60, 73, 95, 232], 5, ('x', 24), 129), ([98, 53, 68, 79, 95, 208], 10, ('x', 16), 119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vmaxph", ("x", a), b, 2, cc, 6))
                base = [98,181,100,74,95,209]
                bad = []
                for idx, val in [(1,245),(1,165),(1,182),(1,180),(1,189),(1,185),(2,228),(2,96),(2,101),(2,102),(3,10),(3,42),(3,106),(3,82),(3,66),(3,72),(4,88),(4,94),(4,96),(4,0),(5,81),(5,145),(5,17)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAAAAAA, 0x55555555, (1 << 31) | 1, 0xFF, 0xFF << 24, 0xFF00FF00]:
                    m = machine(mod, k={2: mask}, zmm={2: pack_words(OLD), 3: pack_halves(SRC1), 17: pack_halves(SRC2)})
                    m.step(dec(mod, [98,181,100,74,95,209]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack_words(OLD), 3: pack_halves(SRC1), 17: pack_halves(SRC2)})
                    m.step(dec(mod, [98,181,100,202,95,209]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack_words(OLD), 0: pack_halves(SRC1), 31: pack_halves(SRC2B)})
                m.step(dec(mod, [98,21,124,207,95,255])); self.assertEqual(m.zmm[15], model(SRC1, SRC2B, OLD, ALL, 1))
                m = machine(mod, k={1: 0x55555555}, zmm={0: pack_words(OLD), 15: pack_halves(SRC1), 16: pack_halves(SRC2)})
                m.step(dec(mod, [98,181,4,73,95,192])); self.assertEqual(m.zmm[0], model(SRC1, SRC2, OLD, 0x55555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAA}, zmm={9: pack_words(OLD), 5: pack_halves(SRC1), 20: pack_halves(SRC2B)})
                m.step(dec(mod, [98,53,84,75,95,204])); self.assertEqual(m.zmm[9], model(SRC1, SRC2B, OLD, 0xAAAAAAAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack_words(OLD), 14: pack_halves(SRC1), 29: pack_halves(SRC2)})
                m.step(dec(mod, [98,21,12,205,95,197])); self.assertEqual(m.zmm[8], model(SRC1, SRC2, OLD, ALL, 1))
                # dest aliases first source (zmm3): read before write, merging keeps old=src1 words on clear lanes
                src1_words = [half(v) for v in SRC1]
                m = machine(mod, k={2: ALL}, zmm={3: pack_halves(SRC1), 17: pack_halves(SRC2)})
                m.step(dec(mod, [98,181,100,74,95,217])); self.assertEqual(m.zmm[3], model(SRC1, SRC2, src1_words, ALL, 0))
                m = machine(mod, k={2: 0xAAAAAAAA}, zmm={3: pack_halves(SRC1), 17: pack_halves(SRC2)})
                m.step(dec(mod, [98,181,100,74,95,217])); self.assertEqual(m.zmm[3], model(SRC1, SRC2, src1_words, 0xAAAAAAAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack_words(OLD), 3: pack_halves(SRC1), 17: pack_halves(SRC2)})
            m.step(dec(mod, [98,181,100,74,95,209]))
            lanes = [(m.zmm[2] >> (16 * i)) & 0xFFFF for i in range(32)]
            self.assertEqual(lanes[0], half(1.0)); self.assertEqual(lanes[1], half(2.0))
            self.assertEqual(lanes[2], half(1.0)); self.assertEqual(lanes[3], half(1.5))
            self.assertEqual(lanes[4], half(2.25)); self.assertEqual(lanes[5], half(3.5))
            self.assertEqual(lanes[8], half(1024.0)); self.assertEqual(lanes[10], half(65504.0))
            self.assertEqual(lanes[11], half(0.00006103515625))
            # signed zeros: equal, so first-source bits win (-0.0 vs +0.0 -> 0x8000)
            self.assertEqual(lanes[13], 0x8000)
            m = machine(mod, k={2: 0}, zmm={2: pack_words(OLD), 3: pack_halves(SRC1), 17: pack_halves(SRC2)})
            m.step(dec(mod, [98,181,100,74,95,209])); self.assertEqual(m.zmm[2], pack_words(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack_words(OLD), 3: pack_halves(SRC1), 17: pack_halves(SRC2)})
            m.step(dec(mod, [98,181,100,202,95,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 31}, zmm={2: pack_words(OLD), 3: pack_halves(SRC1), 17: pack_halves(SRC2)})
            m.step(dec(mod, [98,181,100,74,95,209]))
            self.assertEqual((m.zmm[2] >> 496) & 0xFFFF, half(max(SRC1[31], SRC2[31])))
            self.assertEqual(m.zmm[2] & ((1 << 496) - 1), pack_words(OLD) & ((1 << 496) - 1))
            # raw-word anchors: NaN payloads, signed zeros, infinities (bit-preserving)
            a_words = [0x7E01, 0x3C00, 0x8000, 0x0000, 0x7C00, 0xFC00, 0x3C00, 0xFC00] + [0x3C00] * 24
            b_words = [0x3C00, 0x7D55, 0x0000, 0x8000, 0x3C00, 0x3C00, 0x7C00, 0xFEAA] + [0x4000] * 24
            m = machine(mod, k={2: ALL}, zmm={2: pack_words(OLD), 3: pack_words(a_words), 17: pack_words(b_words)})
            m.step(dec(mod, [98,181,100,74,95,209]))
            lanes = [(m.zmm[2] >> (16 * i)) & 0xFFFF for i in range(32)]
            self.assertEqual(lanes[0], 0x3C00)   # a NaN -> b bits
            self.assertEqual(lanes[1], 0x7D55)   # b NaN -> b bits (payload kept)
            self.assertEqual(lanes[2], 0x8000)   # -0 vs +0 equal -> a bits
            self.assertEqual(lanes[3], 0x0000)   # +0 vs -0 equal -> a bits
            self.assertEqual(lanes[4], 0x7C00)   # +inf wins
            self.assertEqual(lanes[5], 0x3C00)   # -inf loses to finite
            self.assertEqual(lanes[6], 0x7C00)   # finite vs +inf -> b
            self.assertEqual(lanes[7], 0xFEAA)   # b NaN (negative payload) -> b bits
            self.assertEqual(lanes[8], 0x4000)   # 1.0 vs 2.0 -> b
if __name__ == "__main__": unittest.main()
