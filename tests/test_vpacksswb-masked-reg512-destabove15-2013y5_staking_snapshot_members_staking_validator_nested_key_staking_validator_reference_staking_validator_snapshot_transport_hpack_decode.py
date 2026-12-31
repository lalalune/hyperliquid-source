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
BITS = 8; LANES = 64; LMASK = (1 << BITS) - 1
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & LMASK) << (BITS * i)
    return out
S1 = [0, 128, 127, 255, 128, 255, 129, 255, 255, 255, 0, 0, 1, 0, 42, 0, 127, 0, 128, 0, 255, 0, 0, 1, 255, 127, 0, 255, 214, 255, 232, 3, 255, 127, 0, 128, 128, 255, 129, 255, 255, 255, 0, 0, 1, 0, 42, 0, 127, 0, 128, 0, 255, 0, 0, 1, 255, 127, 0, 255, 214, 255, 232, 3]
S2 = [42, 0, 127, 0, 128, 0, 255, 0, 0, 1, 255, 127, 0, 255, 214, 255, 232, 3, 0, 128, 127, 255, 128, 255, 129, 255, 255, 255, 0, 0, 1, 0, 42, 0, 127, 0, 128, 0, 255, 0, 0, 1, 255, 127, 0, 255, 214, 255, 0, 1, 127, 255, 127, 255, 128, 255, 129, 255, 255, 255, 0, 0, 1, 0]
OLD = [80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 127, 128, 129, 130, 131, 132, 133, 134, 135, 136, 137, 138, 139, 140, 141, 142, 143]
def model(s1, s2, old, mask, z):
    def word(s, i):
        v = s[2 * i] | s[2 * i + 1] << 8
        return v - (1 << 16) if v >> 15 else v
    out = []
    for lane in range(LANES):
        if mask >> lane & 1:
            blk, off = lane // 16, lane % 16
            w = word(s1 if off < 8 else s2, blk * 8 + (off & 7))
            out.append((-128 if w < -128 else 127 if w > 127 else w) & 0xFF)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [([98, 225, 85, 74, 99, 204], 17, ('x', 4), 82, 6), ([98, 225, 85, 202, 99, 204], 17, ('x', 4), 90, 6), ([98, 33, 125, 199, 99, 252], 31, ('x', 20), 271, 6), ([98, 225, 125, 73, 99, 192], 16, ('x', 0), 1, 6), ([98, 129, 85, 74, 99, 207], 17, ('x', 31), 82, 6), ([98, 33, 125, 67, 99, 192], 24, ('x', 16), 259, 6), ([98, 65, 53, 205, 99, 201], 25, ('x', 9), 157, 6), ([98, 161, 117, 70, 99, 225], 20, ('x', 17), 278, 6), ([98, 161, 117, 66, 99, 201], 17, ('x', 17), 274, 6), ([98, 1, 101, 76, 99, 244], 30, ('x', 28), 52, 6)]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpacksswb", ("x", a), b, 64, cc, size))
                base = [98, 225, 85, 74, 99, 204]
                bad = []
                for idx, val in [(1, 241), (1, 224), (1, 226), (1, 227), (1, 233), (1, 237), (2, 213), (2, 81), (2, 84), (2, 86), (2, 87), (2, 80), (3, 10), (3, 42), (3, 106), (3, 90), (3, 72), (4, 103), (4, 98), (4, 100), (4, 102), (4, 104), (5, 76), (5, 12), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 18446744073709551615, 12297829382473034410, 6148914691236517205, 9223372036854775809, 1148435428713435120, 36893488147419103231, 4722366482869645213695]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 225, 85, 74, 99, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 225, 85, 202, 99, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xb0b0b0b0b0b0b0b0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 161, 117, 66, 99, 201]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xb0b0b0b0b0b0b0b0, 0))
                m = machine(mod, k={5: 0xc0c0c0c0c0c0c0c0}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 65, 53, 205, 99, 201]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xc0c0c0c0c0c0c0c0, 1))
                m = machine(mod, k={7: 0xf0f0f0f0f0f0f0f0}, zmm={31: pack(OLD), 16: pack(S1), 20: pack(S1)})
                m.step(dec(mod, [98, 33, 125, 199, 99, 252]))
                self.assertEqual(m.zmm[31], model(S1, S1, OLD, 0xf0f0f0f0f0f0f0f0, 1))
if __name__ == "__main__": unittest.main()
