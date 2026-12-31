import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
import transport_hpack_encode_115  # noqa: E402
MODULES = [staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115, transport_hpack_encode_115]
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
S1 = [32767, 32768, 32767, 32768, 32769, 32767, 43690, 21845, 0, 57005, 258, 61665, 4951, 9320, 65280, 255, 48879, 51966, 32768, 1, 65534, 16384, 49152, 4369, 8738, 13107, 17476, 26214, 30583, 34952, 39321, 43981]
S2 = [32768, 32767, 1, 1, 65535, 0, 21845, 43690, 65535, 3855, 61680, 3870, 65244, 291, 65535, 0, 4660, 2, 32768, 65535, 2, 49152, 16384, 61166, 56797, 52428, 48059, 39321, 34952, 30583, 26214, 21554]
OLD = [42405, 23130, 4369, 8738, 13107, 17476, 26214, 30583, 34952, 39321, 48059, 52428, 56797, 61166, 4660, 17185, 3855, 61680, 6699, 15437, 24175, 28801, 37539, 46277, 55015, 63497, 6956, 15694, 24416, 29058, 37796, 46534]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(LANES):
        if mask >> lane & 1:
            _a = s1[lane] - 65536 if s1[lane] >= 32768 else s1[lane]
            _b = s2[lane] - 65536 if s2[lane] >= 32768 else s2[lane]
            _d = _a - _b
            _d = 32767 if _d > 32767 else (-32768 if _d < -32768 else _d)
            out.append(_d & 0xFFFF)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [([98, 225, 85, 74, 233, 204], 17, ('x', 4), 82, 6), ([98, 225, 85, 202, 233, 204], 17, ('x', 4), 90, 6), ([98, 33, 125, 199, 233, 252], 31, ('x', 20), 271, 6), ([98, 225, 117, 65, 233, 192], 16, ('x', 0), 273, 6), ([98, 129, 85, 74, 233, 207], 17, ('x', 31), 82, 6), ([98, 33, 125, 67, 233, 192], 24, ('x', 16), 259, 6), ([98, 65, 53, 205, 233, 201], 25, ('x', 9), 157, 6), ([98, 161, 117, 70, 233, 225], 20, ('x', 17), 278, 6), ([98, 161, 117, 66, 233, 201], 17, ('x', 17), 274, 6), ([98, 1, 101, 76, 233, 244], 30, ('x', 28), 52, 6)]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpsubsw", ("x", a), b, 64, cc, size))
                base = [98, 225, 85, 74, 233, 204]
                bad = []
                for idx, val in [(1, 224), (1, 226), (1, 227), (1, 241), (2, 213), (2, 81), (2, 84), (2, 86), (2, 87), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (4, 232), (4, 234), (4, 229), (4, 0), (5, 12), (5, 76), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 4294967295, 2863311530, 1431655765, 2147483649, 1010580540, 8589934591, 1099511627775]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 225, 85, 74, 233, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 225, 85, 202, 233, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xb0b0b0b0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 161, 117, 66, 233, 201]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xb0b0b0b0, 0))
                m = machine(mod, k={5: 0xc0c0c0c0}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 65, 53, 205, 233, 201]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xc0c0c0c0, 1))
                m = machine(mod, k={7: 0xf0f0f0f0}, zmm={31: pack(OLD), 16: pack(S1), 20: pack(S1)})
                m.step(dec(mod, [98, 33, 125, 199, 233, 252]))
                self.assertEqual(m.zmm[31], model(S1, S1, OLD, 0xf0f0f0f0, 1))
if __name__ == "__main__": unittest.main()
