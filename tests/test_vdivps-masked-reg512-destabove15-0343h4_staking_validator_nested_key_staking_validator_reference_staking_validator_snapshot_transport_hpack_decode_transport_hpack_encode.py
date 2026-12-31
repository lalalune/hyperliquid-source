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
BITS = 32; LANES = 16; LMASK = (1 << BITS) - 1
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & LMASK) << (BITS * i)
    return out
S1 = [1065353216, 3221225472, 0, 2147483648, 2143289344, 1075838976, 4286578688, 2139095040, 3217031168, 1056964608, 2139095041, 4290772992, 1120403456, 3267887104, 1, 2147483649]
S2 = [1073741824, 3225419776, 2147483648, 0, 1065353216, 2143363909, 0, 2139095040, 1069547520, 3204448256, 3212836864, 2143634209, 1120272384, 3267756032, 0, 2147483648]
OLD = [286331153, 1011769200, 1737207247, 2462645294, 3188083341, 3913521388, 343992139, 1069430186, 1794868233, 2520306280, 3245744327, 3971182374, 401653125, 1127091172, 1852529219, 2577967266]
def model(s1, s2, old, mask, z):
    import struct as _st
    out = []
    for lane in range(LANES):
        if mask >> lane & 1:
            _fa = _st.unpack('<f', s1[lane].to_bytes(4, 'little'))[0]
            _fb = _st.unpack('<f', s2[lane].to_bytes(4, 'little'))[0]
            try:
                _fr = _fa / _fb
            except ZeroDivisionError:
                _fr = float('nan') if (_fa != _fa or _fa == 0) else (float('-inf') if ((s1[lane] ^ s2[lane]) >> 31) else float('inf'))
            try:
                out.append(int.from_bytes(_st.pack('<f', _fr), 'little'))
            except OverflowError:
                out.append(0xFF800000 if _fr < 0 else 0x7F800000)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [([98, 225, 84, 74, 94, 204], 17, ('x', 4), 82, 6), ([98, 225, 84, 202, 94, 204], 17, ('x', 4), 90, 6), ([98, 33, 124, 199, 94, 252], 31, ('x', 20), 271, 6), ([98, 225, 116, 65, 94, 192], 16, ('x', 0), 273, 6), ([98, 129, 84, 74, 94, 207], 17, ('x', 31), 82, 6), ([98, 33, 124, 67, 94, 192], 24, ('x', 16), 259, 6), ([98, 65, 52, 205, 94, 201], 25, ('x', 9), 157, 6), ([98, 161, 116, 70, 94, 225], 20, ('x', 17), 278, 6), ([98, 161, 116, 66, 94, 201], 17, ('x', 17), 274, 6), ([98, 1, 100, 76, 94, 244], 30, ('x', 28), 52, 6)]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vdivps", ("x", a), b, 64, cc, size))
                base = [98, 225, 84, 74, 94, 204]
                bad = []
                for idx, val in [(1, 224), (1, 226), (1, 227), (1, 241), (2, 212), (2, 80), (2, 85), (2, 86), (2, 87), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (4, 86), (4, 95), (4, 96), (4, 255), (4, 0), (5, 12), (5, 76), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 12297829382473034410, 6148914691236517205, 32769, 4340410370284600380, 131071, 16777215]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 225, 84, 74, 94, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 225, 84, 202, 94, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xb0b0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 161, 116, 66, 94, 201]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xb0b0, 0))
                m = machine(mod, k={5: 0xc0c0}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 65, 52, 205, 94, 201]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xc0c0, 1))
                m = machine(mod, k={7: 0xf0f0}, zmm={31: pack(OLD), 16: pack(S1), 20: pack(S1)})
                m.step(dec(mod, [98, 33, 124, 199, 94, 252]))
                self.assertEqual(m.zmm[31], model(S1, S1, OLD, 0xf0f0, 1))
if __name__ == "__main__": unittest.main()
