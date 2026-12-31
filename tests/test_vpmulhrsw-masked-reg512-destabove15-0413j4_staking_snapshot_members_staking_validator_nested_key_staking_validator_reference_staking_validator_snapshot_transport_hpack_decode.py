import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
MODULES = [staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115]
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
BITS = 16; LANES = 32; LMASK = (1 << BITS) - 1
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & LMASK) << (BITS * i)
    return out
S1 = [32768, 32768, 32767, 65535, 1, 0, 16384, 49152, 12345, 57344, 21845, 43690, 2, 65534, 30000, 35536, 4660, 60876, 32766, 32769, 1000, 64536, 10794, 54741, 255, 65280, 4951, 60585, 24576, 40960, 1, 65535]
S2 = [32768, 32767, 32767, 65535, 65535, 12345, 16384, 16384, 57344, 12345, 21845, 43690, 32767, 32768, 35536, 30000, 60876, 4660, 32769, 32766, 64536, 1000, 54741, 10794, 65280, 255, 60585, 4951, 40960, 24576, 32768, 1]
OLD = [4369, 8738, 13107, 17476, 21845, 26214, 30583, 34952, 39321, 43690, 48059, 52428, 56797, 61166, 65535, 4368, 8737, 13106, 17475, 21844, 26213, 30582, 34951, 39320, 43689, 48058, 52427, 56796, 61165, 65534, 4367, 8736]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(LANES):
        if mask >> lane & 1:
            _sa = s1[lane]-0x10000 if s1[lane]>=0x8000 else s1[lane]
            _sb = s2[lane]-0x10000 if s2[lane]>=0x8000 else s2[lane]
            out.append((((_sa*_sb)>>14)+1)>>1 & 0xFFFF if False else ((((_sa*_sb)>>14)+1)>>1) & 0xFFFF)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [([98, 226, 85, 74, 11, 204], 17, ('x', 4), 82, 6), ([98, 226, 85, 202, 11, 204], 17, ('x', 4), 90, 6), ([98, 34, 125, 199, 11, 252], 31, ('x', 20), 271, 6), ([98, 226, 117, 65, 11, 192], 16, ('x', 0), 273, 6), ([98, 130, 85, 74, 11, 207], 17, ('x', 31), 82, 6), ([98, 34, 125, 67, 11, 192], 24, ('x', 16), 259, 6), ([98, 66, 53, 205, 11, 201], 25, ('x', 9), 157, 6), ([98, 162, 117, 70, 11, 225], 20, ('x', 17), 278, 6), ([98, 162, 117, 66, 11, 201], 17, ('x', 17), 274, 6), ([98, 2, 101, 76, 11, 244], 30, ('x', 28), 52, 6)]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmulhrsw", ("x", a), b, 64, cc, size))
                base = [98, 226, 85, 74, 11, 204]
                bad = []
                for idx, val in [(1, 224), (1, 225), (1, 227), (1, 242), (2, 213), (2, 81), (2, 84), (2, 86), (2, 87), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (4, 10), (4, 12), (4, 255), (4, 0), (5, 12), (5, 76), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 4294967295, 12297829382473034410, 6148914691236517205, 2147483649, 4340410370284600380, 8589934591, 1099511627775]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 226, 85, 74, 11, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 226, 85, 202, 11, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xb0b0b0b0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 162, 117, 66, 11, 201]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xb0b0b0b0, 0))
                m = machine(mod, k={5: 0xc0c0c0c0}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 66, 53, 205, 11, 201]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xc0c0c0c0, 1))
                m = machine(mod, k={7: 0xf0f0f0f0}, zmm={31: pack(OLD), 16: pack(S1), 20: pack(S1)})
                m.step(dec(mod, [98, 34, 125, 199, 11, 252]))
                self.assertEqual(m.zmm[31], model(S1, S1, OLD, 0xf0f0f0f0, 1))
if __name__ == "__main__": unittest.main()
