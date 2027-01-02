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
SRC1W = [half(v) for v in SRC1]; SRC2W = [half(v) for v in SRC2]; SRC2BW = [half(v) for v in SRC2B]
SRC1W[0]=0x7E01; SRC2W[0]=half(1.0)
SRC1W[1]=half(1.0); SRC2W[1]=0xFE02
SRC1W[2]=0x8000; SRC2W[2]=0x0000
SRC1W[3]=0x0000; SRC2W[3]=0x8000
SRC1W[7]=half(0.25); SRC2W[7]=0xFC00
SRC1W[8]=0xFC00; SRC2W[8]=0x7C00
SRC1W[13]=0x8000; SRC2W[13]=0x8000
SRC1W[14]=half(100.0); SRC2W[14]=0x7D01
SRC1W[15]=0xFE03; SRC2W[15]=half(-100.0)
OLD = [(i * 0x0501 + 7) & 0xFFFF for i in range(32)]
def model(src1w, src2w, old, mask, z):
    out = []
    for lane in range(32):
        if mask >> lane & 1:
            a_bits, b_bits = src1w[lane], src2w[lane]
            a_val = struct.unpack("<e", struct.pack("<H", a_bits))[0]
            b_val = struct.unpack("<e", struct.pack("<H", b_bits))[0]
            out.append(b_bits if (a_val > b_val or a_val != a_val or b_val != b_val) else a_bits)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack_words(out)
ALL = (1 << 32) - 1
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 181, 100, 74, 93, 209], 2, ('x', 17), 50), ([98, 181, 100, 202, 93, 209], 2, ('x', 17), 58), ([98, 21, 124, 207, 93, 255], 15, ('x', 31), 15), ([98, 181, 4, 73, 93, 192], 0, ('x', 16), 241), ([98, 53, 84, 75, 93, 204], 9, ('x', 20), 83), ([98, 21, 12, 205, 93, 197], 8, ('x', 29), 237), ([98, 181, 116, 78, 93, 251], 7, ('x', 19), 22), ([98, 181, 44, 76, 93, 221], 3, ('x', 21), 164), ([98, 53, 76, 74, 93, 230], 12, ('x', 22), 98), ([98, 181, 108, 73, 93, 201], 1, ('x', 17), 33), ([98, 149, 60, 73, 93, 232], 5, ('x', 24), 129), ([98, 53, 68, 79, 93, 208], 10, ('x', 16), 119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vminph", ("x", a), b, 2, cc, 6))
                base = [98,181,100,74,93,209]
                bad = []
                for idx, val in [(1,245),(1,165),(1,182),(1,180),(1,189),(1,185),(2,228),(2,96),(2,101),(2,102),(3,10),(3,42),(3,106),(3,82),(3,66),(3,72),(4,88),(4,92),(4,102),(4,0),(5,81),(5,145),(5,17)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAAAAAA, 0x55555555, (1 << 31) | 1, 0xFF, 0xFF << 24, 0xFF00FF00]:
                    m = machine(mod, k={2: mask}, zmm={2: pack_words(OLD), 3: pack_words(SRC1W), 17: pack_words(SRC2W)})
                    m.step(dec(mod, [98,181,100,74,93,209]))
                    self.assertEqual(m.zmm[2], model(SRC1W, SRC2W, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1W, SRC2W, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack_words(OLD), 3: pack_words(SRC1W), 17: pack_words(SRC2W)})
                    m.step(dec(mod, [98,181,100,202,93,209]))
                    self.assertEqual(m.zmm[2], model(SRC1W, SRC2W, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack_words(OLD), 0: pack_words(SRC1W), 31: pack_words(SRC2BW)})
                m.step(dec(mod, [98,21,124,207,93,255])); self.assertEqual(m.zmm[15], model(SRC1W, SRC2BW, OLD, ALL, 1))
                m = machine(mod, k={1: 0x55555555}, zmm={0: pack_words(OLD), 15: pack_words(SRC1W), 16: pack_words(SRC2W)})
                m.step(dec(mod, [98,181,4,73,93,192])); self.assertEqual(m.zmm[0], model(SRC1W, SRC2W, OLD, 0x55555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAA}, zmm={9: pack_words(OLD), 5: pack_words(SRC1W), 20: pack_words(SRC2BW)})
                m.step(dec(mod, [98,53,84,75,93,204])); self.assertEqual(m.zmm[9], model(SRC1W, SRC2BW, OLD, 0xAAAAAAAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack_words(OLD), 14: pack_words(SRC1W), 29: pack_words(SRC2W)})
                m.step(dec(mod, [98,21,12,205,93,197])); self.assertEqual(m.zmm[8], model(SRC1W, SRC2W, OLD, ALL, 1))
                # dest aliases first source (zmm3): read before write, merging keeps old=src1 words on clear lanes
                src1_words = list(SRC1W)
                m = machine(mod, k={2: ALL}, zmm={3: pack_words(SRC1W), 17: pack_words(SRC2W)})
                m.step(dec(mod, [98,181,100,74,93,217])); self.assertEqual(m.zmm[3], model(SRC1W, SRC2W, src1_words, ALL, 0))
                m = machine(mod, k={2: 0xAAAAAAAA}, zmm={3: pack_words(SRC1W), 17: pack_words(SRC2W)})
                m.step(dec(mod, [98,181,100,74,93,217])); self.assertEqual(m.zmm[3], model(SRC1W, SRC2W, src1_words, 0xAAAAAAAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack_words(OLD), 3: pack_words(SRC1W), 17: pack_words(SRC2W)})
            m.step(dec(mod, [98,181,100,74,93,209]))
            lanes = [(m.zmm[2] >> (16 * i)) & 0xFFFF for i in range(32)]
            self.assertEqual(lanes[0], half(1.0)); self.assertEqual(lanes[1], 0xFE02)
            self.assertEqual(lanes[2], 0x8000); self.assertEqual(lanes[3], 0x0000)
            self.assertEqual(lanes[4], half(0.75)); self.assertEqual(lanes[5], half(-3.5)); self.assertEqual(lanes[6], half(-0.5)); self.assertEqual(lanes[7], 0xFC00); self.assertEqual(lanes[8], 0xFC00); self.assertEqual(lanes[10], half(1.0))
            self.assertEqual(lanes[11], half(0.00006103515625)); self.assertEqual(lanes[12], half(-3.0)); self.assertEqual(lanes[13], 0x8000); self.assertEqual(lanes[14], 0x7D01); self.assertEqual(lanes[15], half(-100.0))
            m = machine(mod, k={2: 0}, zmm={2: pack_words(OLD), 3: pack_words(SRC1W), 17: pack_words(SRC2W)})
            m.step(dec(mod, [98,181,100,74,93,209])); self.assertEqual(m.zmm[2], pack_words(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack_words(OLD), 3: pack_words(SRC1W), 17: pack_words(SRC2W)})
            m.step(dec(mod, [98,181,100,202,93,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 31}, zmm={2: pack_words(OLD), 3: pack_words(SRC1W), 17: pack_words(SRC2W)})
            m.step(dec(mod, [98,181,100,74,93,209]))
            self.assertEqual((m.zmm[2] >> 496) & 0xFFFF, SRC1W[31])
            self.assertEqual(m.zmm[2] & ((1 << 496) - 1), pack_words(OLD) & ((1 << 496) - 1))
            # equal finite max returns first bits and +inf vs finite returns second bits
            big = [65504.0] + [0.0] * 31; infs = [float("inf")] + [1.0] * 31
            m = machine(mod, k={2: ALL}, zmm={2: pack_words(OLD), 3: pack_halves(big), 17: pack_halves(big)})
            m.step(dec(mod, [98,181,100,74,93,209])); self.assertEqual(m.zmm[2] & 0xFFFF, half(65504.0))
            m = machine(mod, k={2: ALL}, zmm={2: pack_words(OLD), 3: pack_halves(infs), 17: pack_words(SRC2W)})
            m.step(dec(mod, [98,181,100,74,93,209])); self.assertEqual(m.zmm[2] & 0xFFFF, half(1.0))
if __name__ == "__main__": unittest.main()
