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
BITS = 64; LANES = 8; LMASK = (1 << BITS) - 1
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & LMASK) << (BITS * i)
    return out
S1 = [4621819117588971520, 13843502304583483392, 0, 4638373364656766976, 13826050856027422720, 4756540486875873280, 4613937818241073152, 13875374947649454080]
S2 = [4616189618054758400, 4611686018427387904, 4617315517961601024, 13821547256400052224, 4602678819172646912, 4613937818241073152, 13835058055282163712, 4619567317775286272]
OLD = [4609434218613702656, 13836183955189006336, 4615063718147915776, 13840124604862955520, 4617878467915022336, 13842376404676640768, 4620130267728707584, 13844346729513615360]
def model(s1, s2, old, mask, z):
    import struct as _st
    out = []
    for lane in range(LANES):
        if mask >> lane & 1:
            _a = _st.unpack('<d', _st.pack('<Q', s1[lane]))[0]
            _b = _st.unpack('<d', _st.pack('<Q', s2[lane]))[0]
            try:
                _r = _a / _b
            except ZeroDivisionError:
                _r = float('nan')
            out.append(_st.unpack('<Q', _st.pack('<d', _r))[0])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [([98, 225, 213, 74, 94, 204], 17, ('x', 4), 82, 6), ([98, 225, 213, 202, 94, 204], 17, ('x', 4), 90, 6), ([98, 33, 253, 199, 94, 252], 31, ('x', 20), 271, 6), ([98, 225, 245, 65, 94, 192], 16, ('x', 0), 273, 6), ([98, 129, 213, 74, 94, 207], 17, ('x', 31), 82, 6), ([98, 33, 253, 67, 94, 192], 24, ('x', 16), 259, 6), ([98, 65, 181, 205, 94, 201], 25, ('x', 9), 157, 6), ([98, 161, 245, 70, 94, 225], 20, ('x', 17), 278, 6), ([98, 161, 245, 66, 94, 201], 17, ('x', 17), 274, 6), ([98, 1, 229, 76, 94, 244], 30, ('x', 28), 52, 6)]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vdivpd", ("x", a), b, 64, cc, size))
                base = [98, 225, 213, 74, 94, 204]
                bad = []
                for idx, val in [(1, 224), (1, 226), (1, 227), (1, 241), (2, 85), (2, 209), (2, 212), (2, 214), (2, 215), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (4, 95), (4, 93), (4, 255), (4, 0), (5, 12), (5, 76), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 12297829382473034410, 6148914691236517205, 129, 4340410370284600380, 511, 65535]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 225, 213, 74, 94, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 225, 213, 202, 94, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xb0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 161, 245, 66, 94, 201]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xb0, 0))
                m = machine(mod, k={5: 0xc0}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 65, 181, 205, 94, 201]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xc0, 1))
                m = machine(mod, k={7: 0xf0}, zmm={31: pack(OLD), 16: pack(S1), 20: pack(S1)})
                m.step(dec(mod, [98, 33, 253, 199, 94, 252]))
                self.assertEqual(m.zmm[31], model(S1, S1, OLD, 0xf0, 1))
if __name__ == "__main__": unittest.main()
