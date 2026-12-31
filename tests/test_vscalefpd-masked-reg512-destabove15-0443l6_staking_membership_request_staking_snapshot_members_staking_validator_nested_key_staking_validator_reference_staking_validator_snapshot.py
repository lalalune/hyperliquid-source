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
S1 = [4609434218613702656, 13835058055282163712, 0, 9223372036854775808, 9218868437227405312, 4613937818241073152, 9214871658872686752, 1]
S2 = [4613712638259704627, 13834607695319426662, 4617315517961601024, 9218868437227405312, 18442240474082181120, 9221120237041090560, 4636737291354636288, 13835058055282163712]
OLD = [1229782938247303441, 1424516231212586616, 1619249524177869791, 1813982817143152966, 2008716110108436141, 2203449403073719316, 2398182696039002491, 2592915989004285666]
def model(s1, s2, old, mask, z):
    import struct as _st, math as _ma
    out = []
    for lane in range(LANES):
        if mask >> lane & 1:
            _a=s1[lane]; _fa=_st.unpack('<d',_a.to_bytes(8,'little'))[0]; _fb=_st.unpack('<d',s2[lane].to_bytes(8,'little'))[0]; _sgn=0x8000000000000000 if _a>>63 else 0
            if _fa!=_fa or _fb!=_fb: out.append(0x7FF8000000000000)
            elif _ma.isinf(_fa): out.append(0x7FF8000000000000 if (_ma.isinf(_fb) and _fb<0) else _a)
            elif _fa==0: out.append(0x7FF8000000000000 if (_ma.isinf(_fb) and _fb>0) else _a)
            elif _ma.isinf(_fb): out.append((_sgn|0x7FF0000000000000) if _fb>0 else _sgn)
            else:
                _e=max(-2100,min(2100,_ma.floor(_fb)))
                try: _fr=_ma.ldexp(_fa,_e)
                except OverflowError: _fr=float('-inf') if _fa<0 else float('inf')
                out.append(int.from_bytes(_st.pack('<d',_fr),'little') if _fr!=0 else _sgn)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [([98, 226, 213, 74, 44, 204], 17, ('x', 4), 82, 6), ([98, 226, 213, 202, 44, 204], 17, ('x', 4), 90, 6), ([98, 34, 253, 199, 44, 252], 31, ('x', 20), 271, 6), ([98, 226, 245, 65, 44, 192], 16, ('x', 0), 273, 6), ([98, 130, 213, 74, 44, 207], 17, ('x', 31), 82, 6), ([98, 34, 253, 67, 44, 192], 24, ('x', 16), 259, 6), ([98, 66, 181, 205, 44, 201], 25, ('x', 9), 157, 6), ([98, 162, 245, 70, 44, 225], 20, ('x', 17), 278, 6), ([98, 162, 245, 66, 44, 201], 17, ('x', 17), 274, 6), ([98, 2, 229, 76, 44, 244], 30, ('x', 28), 52, 6)]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vscalefpd", ("x", a), b, 64, cc, size))
                base = [98, 226, 213, 74, 44, 204]
                bad = []
                for idx, val in [(1, 224), (1, 225), (1, 227), (1, 242), (2, 85), (2, 209), (2, 212), (2, 214), (2, 215), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (4, 45), (4, 43), (4, 56), (4, 255), (4, 0), (5, 12), (5, 76), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 12297829382473034410, 6148914691236517205, 129, 4340410370284600380, 511, 65535]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 226, 213, 74, 44, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 226, 213, 202, 44, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xb0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 162, 245, 66, 44, 201]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xb0, 0))
                m = machine(mod, k={5: 0xc0}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 66, 181, 205, 44, 201]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xc0, 1))
                m = machine(mod, k={7: 0xf0}, zmm={31: pack(OLD), 16: pack(S1), 20: pack(S1)})
                m.step(dec(mod, [98, 34, 253, 199, 44, 252]))
                self.assertEqual(m.zmm[31], model(S1, S1, OLD, 0xf0, 1))
if __name__ == "__main__": unittest.main()
