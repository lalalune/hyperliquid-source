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

def packw(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out

S1 = [0, 1, -1, 32767, -32768, 100, -100, 12345, -12345, 5, -5, 30000, -30000, 42, -42, 7, -7, 999, -999, 16384, -16384, 2, -2, 32766, -32767, 11, -11, 500, -500, 1, 0, -32768]
S2 = [0, -1, 1, -32768, 32767, -100, 100, -12345, 12345, 5, -6, -30000, 30000, -42, 42, -7, 7, -999, 999, -16384, 16384, -2, 2, -32767, 32766, -11, 11, -500, 500, 0, 1, 32767]
OLD = [9, 8, 7, 6, 5, 4, 3, 2, 1, -1, -2, -3, -4, -5, -6, -7, -8, -9, 10, -10, 20, -20, 30, -30, 40, -40, 50, -50, 60, -60, 70, -70]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(32):
        if mask >> lane & 1: out.append(max(s1[lane], s2[lane]))
        elif z: out.append(0)
        else: out.append(old[lane])
    return packw(out)

class MaskedReg512DestAbove15Vpmaxsw(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [([98, 225, 85, 74, 238, 204], 17, ("x", 4), 82, 6), ([98, 225, 85, 202, 238, 204], 17, ("x", 4), 90, 6), ([98, 97, 85, 207, 238, 252], 31, ("x", 4), 95, 6), ([98, 225, 125, 73, 238, 192], 16, ("x", 0), 1, 6), ([98, 129, 85, 74, 238, 207], 17, ("x", 31), 82, 6), ([98, 33, 125, 67, 238, 192], 24, ("x", 16), 259, 6), ([98, 65, 53, 205, 238, 201], 25, ("x", 9), 157, 6), ([98, 161, 117, 70, 238, 225], 20, ("x", 17), 278, 6), ([98, 161, 117, 66, 238, 201], 17, ("x", 17), 274, 6), ([98, 1, 101, 76, 238, 244], 30, ("x", 28), 52, 6)]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpmaxsw", ("x", a), b, 64, cc, size))
                bad = [[98, 241, 85, 74, 238, 204], [98, 224, 85, 74, 238, 204], [98, 226, 85, 74, 238, 204], [98, 227, 85, 74, 238, 204], [98, 229, 85, 74, 238, 204], [98, 225, 213, 74, 238, 204], [98, 225, 81, 74, 238, 204], [98, 225, 84, 74, 238, 204], [98, 225, 86, 74, 238, 204], [98, 225, 87, 74, 238, 204], [98, 225, 85, 10, 238, 204], [98, 225, 85, 42, 238, 204], [98, 225, 85, 106, 238, 204], [98, 225, 85, 90, 238, 204], [98, 225, 85, 72, 238, 204], [98, 225, 85, 74, 0, 204], [98, 225, 85, 74, 255, 204], [98, 225, 85, 74, 238, 76], [98, 225, 85, 74, 238, 12], [98, 225, 85, 74, 238, 140], [98, 225, 85, 74, 234, 204]]
                bad.append([0x66] + [98, 225, 85, 74, 238, 204]); bad.append([0x48] + [98, 225, 85, 74, 238, 204])
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFFFFFF, 0xAAAAAAAA, 0x55555555, 0x80000001, 0x0FF00FF0, 0x1FFFFFFFF, 0xFFFFFFFFFFFFFFFF]:
                    m = machine(mod, k={2: mask}, zmm={17: packw(OLD) | (0xFF << 512), 5: packw(S1), 4: packw(S2)})
                    m.step(dec(mod, [98, 225, 85, 74, 238, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: packw(OLD) | (0xFF << 512), 5: packw(S1), 4: packw(S2)})
                    m.step(dec(mod, [98, 225, 85, 202, 238, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xB0B0B0B0}, zmm={17: packw(S1)})
                m.step(dec(mod, [98, 161, 117, 66, 238, 201]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xB0B0B0B0, 0))
                m = machine(mod, k={5: 0xC0C0C0C0}, zmm={25: packw(OLD), 9: packw(S2)})
                m.step(dec(mod, [98, 65, 53, 205, 238, 201]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xC0C0C0C0, 1))
                m = machine(mod, k={7: 0xF0F0F0F0}, zmm={31: packw(OLD), 5: packw(S1), 4: packw(S2)})
                m.step(dec(mod, [98, 97, 85, 207, 238, 252]))
                self.assertEqual(m.zmm[31], model(S1, S2, OLD, 0xF0F0F0F0, 1))
if __name__ == "__main__": unittest.main()
