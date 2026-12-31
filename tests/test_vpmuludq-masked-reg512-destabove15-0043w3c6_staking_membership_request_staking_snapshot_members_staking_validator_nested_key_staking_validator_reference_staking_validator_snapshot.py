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
def pack_in(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
S1 = [0, 4294967295, 1, 2, 4294967295, 305419896, 2147483648, 2147483647, 65536, 3, 3735928559, 65535, 4294901760, 5, 16843009, 2779096485]
S2 = [4294967295, 4294967295, 4294967295, 4294967295, 2, 2596069104, 2, 2, 65536, 286331153, 65537, 65535, 65536, 0, 16843009, 1515870810]
OLD = [81985529216486895, 18364758544493064720, 12297829382473034410, 6148914691236517205, 4294967295, 18446744069414584320, 1311768467750121217, 1085102596360827120]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(LANES):
        if mask >> lane & 1:
            out.append((s1[2*lane] * s2[2*lane]) & 0xFFFFFFFFFFFFFFFF)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [([98, 225, 213, 74, 244, 204], 17, ('x', 4), 82, 6), ([98, 225, 213, 202, 244, 204], 17, ('x', 4), 90, 6), ([98, 33, 253, 199, 244, 252], 31, ('x', 20), 271, 6), ([98, 225, 245, 65, 244, 192], 16, ('x', 0), 273, 6), ([98, 129, 213, 74, 244, 207], 17, ('x', 31), 82, 6), ([98, 33, 253, 67, 244, 192], 24, ('x', 16), 259, 6), ([98, 65, 181, 205, 244, 201], 25, ('x', 9), 157, 6), ([98, 161, 245, 70, 244, 225], 20, ('x', 17), 278, 6), ([98, 161, 245, 66, 244, 201], 17, ('x', 17), 274, 6), ([98, 1, 229, 76, 244, 244], 30, ('x', 28), 52, 6)]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmuludq", ("x", a), b, 64, cc, size))
                base = [98, 225, 213, 74, 244, 204]
                bad = []
                for idx, val in [(1, 224), (1, 226), (1, 227), (1, 241), (2, 85), (2, 209), (2, 212), (2, 214), (2, 215), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (4, 243), (4, 245), (4, 255), (4, 0), (5, 12), (5, 76), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 170, 85, 129, 60, 511, 65535]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack_in(S1), 4: pack_in(S2)})
                    m.step(dec(mod, [98, 225, 213, 74, 244, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack_in(S1), 4: pack_in(S2)})
                    m.step(dec(mod, [98, 225, 213, 202, 244, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xb0}, zmm={17: pack_in(S1)})
                m.step(dec(mod, [98, 161, 245, 66, 244, 201]))
                self.assertEqual(m.zmm[17], model(S1, S1, [pack_in(S1) >> (64*i) & 0xFFFFFFFFFFFFFFFF for i in range(8)], 0xb0, 0))
                m = machine(mod, k={5: 0xc0}, zmm={25: pack(OLD), 9: pack_in(S2)})
                m.step(dec(mod, [98, 65, 181, 205, 244, 201]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xc0, 1))
                m = machine(mod, k={7: 0xf0}, zmm={31: pack(OLD), 16: pack_in(S1), 20: pack_in(S1)})
                m.step(dec(mod, [98, 33, 253, 199, 244, 252]))
                self.assertEqual(m.zmm[31], model(S1, S1, OLD, 0xf0, 1))
if __name__ == "__main__": unittest.main()
