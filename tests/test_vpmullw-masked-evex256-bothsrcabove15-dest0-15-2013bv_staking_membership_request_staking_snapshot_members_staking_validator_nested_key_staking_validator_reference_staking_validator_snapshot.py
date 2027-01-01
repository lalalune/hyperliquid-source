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
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
SRC1 = [2, 65533, 32768, 32767, 65535, 4660, 0, 16384, 32768, 32767, 1, 65534, 16384, 8192, 4660, 32769]
SRC2 = [3, 4, 2, 2, 65535, 16, 5, 4, 65535, 2, 4, 32768, 16, 3, 65533, 5]
OLD = [40960, 40961, 40962, 40963, 40964, 40965, 40966, 40967, 40968, 40969, 40970, 40971, 40972, 40973, 40974, 40975]
def s16(v): return v - 0x10000 if v & 0x8000 else v
def model(src1, src2, mask, z, old):
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append((s16(src1[lane]) * s16(src2[lane])) & 0xFFFF)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg256BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 117, 34, 213, 210], 2, ('x', 18), 274, 6), ([98, 177, 117, 162, 213, 210], 2, ('x', 18), 282, 6), ([98, 17, 5, 167, 213, 255], 15, ('x', 31), 511, 6), ([98, 177, 125, 33, 213, 192], 0, ('x', 16), 257, 6), ([98, 49, 21, 35, 213, 204], 9, ('x', 20), 467, 6), ([98, 17, 93, 165, 213, 197], 8, ('x', 29), 333, 6), ([98, 177, 29, 38, 213, 251], 7, ('x', 19), 454, 6), ([98, 177, 13, 36, 213, 221], 3, ('x', 21), 484, 6), ([98, 49, 101, 34, 213, 230], 12, ('x', 22), 306, 6), ([98, 177, 117, 33, 213, 201], 1, ('x', 17), 273, 6), ([98, 145, 61, 33, 213, 232], 5, ('x', 24), 385, 6), ([98, 49, 5, 39, 213, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmullw", ("x", a), b, 32, cc, size))
                base = [98, 177, 117, 34, 213, 210]
                bad = []
                for idx, val in [(1, 176), (1, 178), (1, 179), (1, 241), (1, 161), (1, 185), (1, 181), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 2), (3, 66), (3, 98), (3, 32), (3, 50), (3, 42), (4, 212), (4, 214), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 43690, 21845, 42405, 15420, 1114111, 38550]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 256), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 177, 117, 34, 213, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, mask, 0, OLD), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, mask, 0, OLD) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 177, 117, 162, 213, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, mask, 1, OLD), hex(mask))
                m = machine(mod, k={7: 0xFFFF}, zmm={31: pack(SRC1)})
                m.step(dec(mod, [98, 17, 5, 167, 213, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC1, 0xFFFF, 1, [0]*16))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack(OLD), 16: pack(SRC2)})
                m.step(dec(mod, [98, 177, 125, 33, 213, 192]))
                self.assertEqual(m.zmm[0], model(SRC2, SRC2, 0x5555, 0, OLD))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack(OLD), 29: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98, 49, 21, 35, 213, 204]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2, 0xAAAA, 0, OLD))
                m = machine(mod, k={5: 0xFFFF}, zmm={8: pack(OLD), 20: pack(SRC1), 29: pack(SRC2)})
                m.step(dec(mod, [98, 17, 93, 165, 213, 197]))
                self.assertEqual(m.zmm[8], model(SRC1, SRC2, 0xFFFF, 1, OLD))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFFFF}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 117, 34, 213, 210]))
            self.assertEqual([((m.zmm[2] >> (16*i)) & 0xFFFF) for i in range(16)],
                             [6, 65524, 0, 65534, 1, 9024, 0, 0, 32768, 65534, 4, 0, 0, 24576, 51556, 32773])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 117, 34, 213, 210]))
            self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 117, 162, 213, 210]))
            self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xAAAA}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 117, 34, 213, 210]))
            self.assertEqual(m.zmm[2] & 0xFFFF, OLD[0])
            self.assertEqual((m.zmm[2] >> 16) & 0xFFFF, 0xFFF4)
if __name__ == "__main__": unittest.main()
