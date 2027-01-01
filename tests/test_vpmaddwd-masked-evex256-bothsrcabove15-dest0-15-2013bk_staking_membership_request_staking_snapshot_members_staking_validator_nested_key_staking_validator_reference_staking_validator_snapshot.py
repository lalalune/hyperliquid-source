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
def pack_words(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
def pack_dwords(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
SRC1 = [-32768, -32768, 32767, 32767, -1, 2, -300, 400, 12345, -23456, 0, 1, -32768, 32767, 1000, -1000]
SRC2 = [-32768, -32768, 32767, -32768, 3, -4, 500, -600, -1111, 2222, 9999, -8888, 2, -3, -7, 7]
OLD = [195948557, 195948558, 195948559, 195948560, 195948561, 195948562, 195948563, 195948564]
def model(src1, src2, old, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1:
            out.append((src1[2*lane]*src2[2*lane] + src1[2*lane+1]*src2[2*lane+1]) & 0xFFFFFFFF)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack_dwords(out)
class MaskedReg256BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 117, 34, 245, 210], 2, ('x', 18), 274, 6), ([98, 177, 117, 162, 245, 210], 2, ('x', 18), 282, 6), ([98, 17, 5, 167, 245, 255], 15, ('x', 31), 511, 6), ([98, 177, 125, 33, 245, 192], 0, ('x', 16), 257, 6), ([98, 49, 21, 35, 245, 204], 9, ('x', 20), 467, 6), ([98, 17, 93, 165, 245, 197], 8, ('x', 29), 333, 6), ([98, 177, 29, 38, 245, 251], 7, ('x', 19), 454, 6), ([98, 177, 13, 36, 245, 221], 3, ('x', 21), 484, 6), ([98, 49, 101, 34, 245, 230], 12, ('x', 22), 306, 6), ([98, 177, 117, 33, 245, 201], 1, ('x', 17), 273, 6), ([98, 145, 61, 33, 245, 232], 5, ('x', 24), 385, 6), ([98, 49, 5, 39, 245, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmaddwd", ("x", a), b, 32, cc, size))
                base = [98, 177, 117, 34, 245, 210]
                bad = []
                for idx, val in [(1, 176), (1, 178), (1, 179), (1, 241), (1, 161), (1, 185), (1, 181), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 2), (3, 66), (3, 98), (3, 32), (3, 50), (3, 42), (4, 244), (4, 246), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 170, 85, 153, 51, 1048831, 102]:
                    m = machine(mod, k={2: mask}, zmm={2: pack_dwords(OLD) | (0xFF << 256), 17: pack_words(SRC1), 18: pack_words(SRC2)})
                    m.step(dec(mod, [98, 177, 117, 34, 245, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack_dwords(OLD), 17: pack_words(SRC1), 18: pack_words(SRC2)})
                    m.step(dec(mod, [98, 177, 117, 162, 245, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFF}, zmm={31: pack_words(SRC1)})
                m.step(dec(mod, [98, 17, 5, 167, 245, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC1, OLD, 0xFF, 1))
                m = machine(mod, k={1: 0x55}, zmm={0: pack_dwords(OLD), 16: pack_words(SRC2)})
                m.step(dec(mod, [98, 177, 125, 33, 245, 192]))
                self.assertEqual(m.zmm[0], model(SRC2, SRC2, OLD, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack_dwords(OLD), 29: pack_words(SRC1), 20: pack_words(SRC2)})
                m.step(dec(mod, [98, 49, 21, 35, 245, 204]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2, OLD, 0xAA, 0))
                m = machine(mod, k={5: 0xFF}, zmm={20: pack_words(SRC1), 29: pack_words(SRC2)})
                m.step(dec(mod, [98, 17, 93, 165, 245, 197]))
                self.assertEqual(m.zmm[8], model(SRC1, SRC2, OLD, 0xFF, 1))
    def test_anchors(self):
        for mod in MODULES:
            # overflow anchor: (-32768)*(-32768)+(-32768)*(-32768) = 2^31
            m = machine(mod, k={2: 0xFF}, zmm={17: pack_words(SRC1), 18: pack_words(SRC2)})
            m.step(dec(mod, [98, 177, 117, 34, 245, 210]))
            self.assertEqual(m.zmm[2] & 0xFFFFFFFF, 0x80000000)
            self.assertEqual((m.zmm[2] >> 32) & 0xFFFFFFFF, (32767*32767 + 32767*(-32768)) & 0xFFFFFFFF)
            m = machine(mod, k={2: 0}, zmm={2: pack_dwords(OLD), 17: pack_words(SRC1), 18: pack_words(SRC2)})
            m.step(dec(mod, [98, 177, 117, 34, 245, 210]))
            self.assertEqual(m.zmm[2], pack_dwords(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack_dwords(OLD), 17: pack_words(SRC1), 18: pack_words(SRC2)})
            m.step(dec(mod, [98, 177, 117, 162, 245, 210]))
            self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0x01}, zmm={2: pack_dwords(OLD) | (0xFF << 256), 17: pack_words(SRC1), 18: pack_words(SRC2)})
            m.step(dec(mod, [98, 177, 117, 34, 245, 210]))
            self.assertEqual(m.zmm[2] >> 256, 0)
            self.assertEqual((m.zmm[2] >> 32) & 0xFFFFFFFF, OLD[1])
if __name__ == "__main__": unittest.main()
