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
def pack_dwords(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
def f32bits(x): return struct.unpack("<I", struct.pack("<f", x))[0]
def bf16(word): return struct.unpack("<f", struct.pack("<I", (word & 0xFFFF) << 16))[0]
# bf16 words for exact small values: 1, 2, -1, 0.5, 4, -2, 3, 0, 8, -0.5, 16, 0.25
B = [0x3F80, 0x4000, 0xBF80, 0x3F00, 0x4080, 0xC000, 0x4040, 0x0000, 0x4100, 0xBF00, 0x4180, 0x3E80]
SRC1 = [B[i % len(B)] for i in range(32)]
SRC2 = [B[(5 * i + 3) % len(B)] for i in range(32)]
SRC2B = [B[(7 * i + 1) % len(B)] for i in range(32)]
OLDV = [float((i % 9) - 4) + 0.5 * (i % 3) for i in range(16)]
OLD = [f32bits(v) for v in OLDV]
def model(src2, src1, old, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1:
            acc = struct.unpack("<f", struct.pack("<I", old[lane]))[0]
            acc += bf16(src1[2 * lane]) * bf16(src2[2 * lane])
            acc += bf16(src1[2 * lane + 1]) * bf16(src2[2 * lane + 1])
            out.append(f32bits(acc))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack_dwords(out)
ALL = (1 << 16) - 1
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 178, 102, 74, 82, 209], 2, ('x', 17), 50), ([98, 178, 102, 202, 82, 209], 2, ('x', 17), 58), ([98, 18, 126, 207, 82, 255], 15, ('x', 31), 15), ([98, 178, 6, 73, 82, 192], 0, ('x', 16), 241), ([98, 50, 86, 75, 82, 204], 9, ('x', 20), 83), ([98, 18, 14, 205, 82, 197], 8, ('x', 29), 237), ([98, 178, 118, 78, 82, 251], 7, ('x', 19), 22), ([98, 178, 46, 76, 82, 221], 3, ('x', 21), 164), ([98, 50, 78, 74, 82, 230], 12, ('x', 22), 98), ([98, 178, 110, 73, 82, 201], 1, ('x', 17), 33), ([98, 146, 62, 73, 82, 232], 5, ('x', 24), 129), ([98, 50, 70, 79, 82, 208], 10, ('x', 16), 119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vdpbf16ps", ("x", a), b, 4, cc, 6))
                base = [98,178,102,74,82,209]
                bad = []
                for idx, val in [(1,242),(1,177),(1,179),(1,162),(1,182),(2,230),(2,101),(2,103),(2,98),(3,72),(3,90),(3,10),(3,42),(3,66),(4,81),(4,83),(4,0),(5,81),(5,145),(5,17)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, (1 << 15) | 1, 0xFF, 0xFF << 8, 0xF0F0]:
                    m = machine(mod, k={2: mask}, zmm={2: pack_dwords(OLD), 3: pack_words(SRC1), 17: pack_words(SRC2)})
                    m.step(dec(mod, [98,178,102,74,82,209]))
                    self.assertEqual(m.zmm[2], model(SRC2, SRC1, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC2, SRC1, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack_dwords(OLD), 3: pack_words(SRC1), 17: pack_words(SRC2)})
                    m.step(dec(mod, [98,178,102,202,82,209]))
                    self.assertEqual(m.zmm[2], model(SRC2, SRC1, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack_dwords(OLD), 0: pack_words(SRC1), 31: pack_words(SRC2B)})
                m.step(dec(mod, [98,18,126,207,82,255])); self.assertEqual(m.zmm[15], model(SRC2B, SRC1, OLD, ALL, 1))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack_dwords(OLD), 15: pack_words(SRC1), 16: pack_words(SRC2)})
                m.step(dec(mod, [98,178,6,73,82,192])); self.assertEqual(m.zmm[0], model(SRC2, SRC1, OLD, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack_dwords(OLD), 5: pack_words(SRC1), 20: pack_words(SRC2B)})
                m.step(dec(mod, [98,50,86,75,82,204])); self.assertEqual(m.zmm[9], model(SRC2B, SRC1, OLD, 0xAAAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack_dwords(OLD), 14: pack_words(SRC1), 29: pack_words(SRC2)})
                m.step(dec(mod, [98,18,14,205,82,197])); self.assertEqual(m.zmm[8], model(SRC2, SRC1, OLD, ALL, 1))
                # dest aliases first source (zmm3): accumulator and
                # bf16 words are the same register, read before write
                alias_old = [pack_words(SRC1) >> (32 * i) & 0xFFFFFFFF for i in range(16)]
                m = machine(mod, k={2: ALL}, zmm={3: pack_words(SRC1), 17: pack_words(SRC2)})
                m.step(dec(mod, [98,178,102,74,82,217])); self.assertEqual(m.zmm[3], model(SRC2, SRC1, alias_old, ALL, 0))
                m = machine(mod, k={2: 0xAAAA}, zmm={3: pack_words(SRC1), 17: pack_words(SRC2)})
                m.step(dec(mod, [98,178,102,74,82,217])); self.assertEqual(m.zmm[3], model(SRC2, SRC1, alias_old, 0xAAAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            # lane0: old -4.0 + 1*0.5 + 2*8 = 12.5 exactly
            m = machine(mod, k={2: 1}, zmm={2: pack_dwords(OLD), 3: pack_words(SRC1), 17: pack_words(SRC2)})
            m.step(dec(mod, [98,178,102,74,82,209]))
            self.assertEqual(m.zmm[2] & 0xFFFFFFFF, f32bits(12.5))
            self.assertEqual(m.zmm[2] >> 32, pack_dwords(OLD) >> 32)
            m = machine(mod, k={2: ALL}, zmm={2: pack_dwords(OLD), 3: pack_words(SRC1), 17: pack_words(SRC2)})
            m.step(dec(mod, [98,178,102,74,82,209])); self.assertEqual(m.zmm[2], model(SRC2, SRC1, OLD, ALL, 0))
            m = machine(mod, k={2: 0}, zmm={2: pack_dwords(OLD), 3: pack_words(SRC1), 17: pack_words(SRC2)})
            m.step(dec(mod, [98,178,102,74,82,209])); self.assertEqual(m.zmm[2], pack_dwords(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack_dwords(OLD), 3: pack_words(SRC1), 17: pack_words(SRC2)})
            m.step(dec(mod, [98,178,102,202,82,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 15}, zmm={2: pack_dwords(OLD), 3: pack_words(SRC1), 17: pack_words(SRC2)})
            m.step(dec(mod, [98,178,102,74,82,209]))
            self.assertEqual(m.zmm[2] & ((1 << 480) - 1), pack_dwords(OLD) & ((1 << 480) - 1))
            self.assertEqual(m.zmm[2] >> 480, model(SRC2, SRC1, OLD, 1 << 15, 0) >> 480)
if __name__ == "__main__": unittest.main()
