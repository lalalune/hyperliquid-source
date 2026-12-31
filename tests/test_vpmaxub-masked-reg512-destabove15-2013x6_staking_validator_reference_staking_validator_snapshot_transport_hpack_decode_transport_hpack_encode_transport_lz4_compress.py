import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
import transport_hpack_encode_115  # noqa: E402
import transport_lz4_compress_115  # noqa: E402
MODULES = [staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115, transport_hpack_encode_115, transport_lz4_compress_115]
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
BITS = 8; LANES = 64; LMASK = (1 << BITS) - 1
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & LMASK) << (BITS * i)
    return out
S1 = [0, 1, 255, 128, 127, 0, 255, 254, 1, 88, 125, 162, 199, 236, 17, 54, 91, 128, 165, 202, 239, 20, 57, 94, 131, 168, 205, 242, 23, 60, 97, 134, 171, 208, 245, 26, 63, 100, 137, 174, 211, 248, 29, 66, 103, 140, 177, 214, 251, 32, 69, 106, 143, 180, 217, 254, 35, 72, 109, 146, 183, 220, 1, 38]
S2 = [0, 255, 1, 128, 1, 255, 0, 255, 0, 58, 149, 240, 75, 166, 1, 92, 183, 18, 109, 200, 35, 126, 217, 52, 143, 234, 69, 160, 251, 86, 177, 12, 103, 194, 29, 120, 211, 46, 137, 228, 63, 154, 245, 80, 171, 6, 97, 188, 23, 114, 205, 40, 131, 222, 57, 148, 239, 74, 165, 0, 91, 182, 17, 108]
OLD = [9, 8, 7, 6, 215, 12, 65, 118, 171, 224, 21, 74, 127, 180, 233, 30, 83, 136, 189, 242, 39, 92, 145, 198, 251, 48, 101, 154, 207, 4, 57, 110, 163, 216, 13, 66, 119, 172, 225, 22, 75, 128, 181, 234, 31, 84, 137, 190, 243, 40, 93, 146, 199, 252, 49, 102, 155, 208, 5, 58, 111, 164, 217, 14]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(LANES):
        if mask >> lane & 1: out.append(max(s1[lane], s2[lane]) & LMASK)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [([98, 225, 85, 74, 222, 204], 17, ('x', 4), 82, 6), ([98, 225, 85, 202, 222, 204], 17, ('x', 4), 90, 6), ([98, 33, 125, 199, 222, 252], 31, ('x', 20), 271, 6), ([98, 225, 125, 73, 222, 192], 16, ('x', 0), 1, 6), ([98, 129, 85, 74, 222, 207], 17, ('x', 31), 82, 6), ([98, 33, 125, 67, 222, 192], 24, ('x', 16), 259, 6), ([98, 65, 53, 205, 222, 201], 25, ('x', 9), 157, 6), ([98, 161, 117, 70, 222, 225], 20, ('x', 17), 278, 6), ([98, 161, 117, 66, 222, 201], 17, ('x', 17), 274, 6), ([98, 1, 101, 76, 222, 244], 30, ('x', 28), 52, 6)]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmaxub", ("x", a), b, 64, cc, size))
                base = [98, 225, 85, 74, 222, 204]
                bad = []
                for idx, val in [(1, 241), (1, 224), (1, 226), (1, 227), (1, 234), (1, 229), (2, 213), (2, 84), (2, 86), (2, 87), (2, 81), (2, 80), (3, 10), (3, 42), (3, 106), (3, 90), (3, 72), (4, 238), (4, 254), (4, 0), (4, 255), (5, 76), (5, 12), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 18446744073709551615, 12297829382473034410, 6148914691236517205, 9223372036854775809, 1148435428713435120, 14757395258967641292, 3689348814741910323]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 225, 85, 74, 222, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 225, 85, 202, 222, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xbbbbbbbbbbbbbbbb}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 161, 117, 66, 222, 201]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xbbbbbbbbbbbbbbbb, 0))
                m = machine(mod, k={5: 0xcccccccccccccccc}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 65, 53, 205, 222, 201]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xcccccccccccccccc, 1))
                m = machine(mod, k={7: 0xffffffffffffffff}, zmm={31: pack(OLD), 16: pack(S1), 20: pack(S1)})
                m.step(dec(mod, [98, 33, 125, 199, 222, 252]))
                self.assertEqual(m.zmm[31], model(S1, S1, OLD, 0xffffffffffffffff, 1))
if __name__ == "__main__": unittest.main()
