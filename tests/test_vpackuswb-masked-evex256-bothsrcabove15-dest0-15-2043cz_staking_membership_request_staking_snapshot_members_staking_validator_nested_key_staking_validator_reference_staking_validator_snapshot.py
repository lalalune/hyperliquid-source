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
def pack_bytes(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out
SRC1 = [-32768, -1, 0, 1, 127, 255, 256, 32767, -100, 42, 200, 300, -2, 254, 1000, 17]
SRC2 = [300, -5, 90, 255, 256, -32768, 0, 128, 255, 255, -1, 64, 511, 33, -300, 7]
OLD = [160, 161, 162, 163, 164, 165, 166, 167, 168, 169, 170, 171, 172, 173, 174, 175, 176, 177, 178, 179, 180, 181, 182, 183, 184, 185, 186, 187, 188, 189, 190, 191]
def sat(w): return 0 if w < 0 else 255 if w > 255 else w
def model(src1, src2, old, mask, z):
    out = []
    for lane128 in range(2):
        for src in (src1, src2):
            for i in range(8):
                idx = len(out)
                if mask >> idx & 1: out.append(sat(src[lane128 * 8 + i]))
                elif z: out.append(0)
                else: out.append(old[idx])
    return pack_bytes(out)
class MaskedReg256BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 117, 34, 103, 210], 2, ('x', 18), 274, 6), ([98, 177, 117, 162, 103, 210], 2, ('x', 18), 282, 6), ([98, 17, 5, 167, 103, 255], 15, ('x', 31), 511, 6), ([98, 177, 125, 33, 103, 192], 0, ('x', 16), 257, 6), ([98, 49, 21, 35, 103, 204], 9, ('x', 20), 467, 6), ([98, 17, 93, 165, 103, 197], 8, ('x', 29), 333, 6), ([98, 177, 29, 38, 103, 251], 7, ('x', 19), 454, 6), ([98, 177, 13, 36, 103, 221], 3, ('x', 21), 484, 6), ([98, 49, 101, 34, 103, 230], 12, ('x', 22), 306, 6), ([98, 177, 117, 33, 103, 201], 1, ('x', 17), 273, 6), ([98, 145, 61, 33, 103, 232], 5, ('x', 24), 385, 6), ([98, 49, 5, 39, 103, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpackuswb", ("x", a), b, 32, cc, size))
                base = [98, 177, 117, 34, 103, 210]
                bad = []
                for idx, val in [(1, 176), (1, 178), (1, 179), (1, 241), (1, 161), (1, 185), (1, 181), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 2), (3, 66), (3, 98), (3, 32), (3, 50), (3, 42), (4, 99), (4, 107), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 4294967295, 2863311530, 1431655765, 2147483649, 65535, 1103806595071, 305419896]:
                    m = machine(mod, k={2: mask}, zmm={2: pack_bytes(OLD) | (0xFF << 256), 17: pack_words(SRC1), 18: pack_words(SRC2)})
                    m.step(dec(mod, [98, 177, 117, 34, 103, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack_bytes(OLD) | (0xFF << 256), 17: pack_words(SRC1), 18: pack_words(SRC2)})
                    m.step(dec(mod, [98, 177, 117, 162, 103, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFFFFFFFF}, zmm={31: pack_words(SRC1)})
                m.step(dec(mod, [98, 17, 5, 167, 103, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC1, OLD, 0xFFFFFFFF, 1))
                m = machine(mod, k={1: 0x55555555}, zmm={16: pack_words(SRC2)})
                m.step(dec(mod, [98, 177, 125, 33, 103, 192]))
                self.assertEqual(m.zmm[0], model(SRC2, SRC2, [0] * 32, 0x55555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAA}, zmm={29: pack_words(SRC1), 20: pack_words(SRC2)})
                m.step(dec(mod, [98, 49, 21, 35, 103, 204]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2, [0] * 32, 0xAAAAAAAA, 0))
                m = machine(mod, k={5: 0xFFFFFFFF}, zmm={20: pack_words(SRC1), 29: pack_words(SRC2)})
                m.step(dec(mod, [98, 17, 93, 165, 103, 197]))
                self.assertEqual(m.zmm[8], model(SRC1, SRC2, OLD, 0xFFFFFFFF, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFFFFFFFF}, zmm={2: pack_bytes(OLD), 17: pack_words(SRC1), 18: pack_words(SRC2)})
            m.step(dec(mod, [98, 177, 117, 34, 103, 210]))
            b = [(m.zmm[2] >> (8 * i)) & 0xFF for i in range(32)]
            self.assertEqual(b[:8], [0, 0, 0, 1, 127, 255, 255, 255])
            self.assertEqual(b[8:16], [255, 0, 90, 255, 255, 0, 0, 128])
            self.assertEqual(b[16:24], [0, 42, 200, 255, 0, 254, 255, 17])
            self.assertEqual(b[24:], [255, 255, 0, 64, 255, 33, 0, 7])
            m = machine(mod, k={2: 0}, zmm={2: pack_bytes(OLD), 17: pack_words(SRC1), 18: pack_words(SRC2)})
            m.step(dec(mod, [98, 177, 117, 34, 103, 210]))
            self.assertEqual(m.zmm[2], pack_bytes(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack_bytes(OLD), 17: pack_words(SRC1), 18: pack_words(SRC2)})
            m.step(dec(mod, [98, 177, 117, 162, 103, 210]))
            self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0x0000FF00}, zmm={2: pack_bytes(OLD), 17: pack_words(SRC1), 18: pack_words(SRC2)})
            m.step(dec(mod, [98, 177, 117, 34, 103, 210]))
            self.assertEqual(m.zmm[2] & 0xFF, OLD[0])
            self.assertEqual((m.zmm[2] >> 64) & 0xFF, 255)
if __name__ == "__main__": unittest.main()
