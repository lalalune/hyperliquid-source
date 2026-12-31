import struct, sys, unittest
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

def packf(vals):
    out = 0
    for i, v in enumerate(vals):
        out |= struct.unpack("<I", struct.pack("<f", v))[0] << (32 * i)
    return out

S1 = [0.0, 1.5, -2.25, 100.0, 3.25, -0.5, 1e10, 7.0, -8.5, 0.125, 1234.5, -1.0, 2.0, 999.75, 5.5, -42.0]
S2 = [0.0, 0.5, -0.25, 1.0, 3.25, 0.5, 1.0, -7.0, 8.5, 0.125, 234.5, -1.0, -2.0, 0.75, 5.0, 42.0]
OLD = [10.0 + i for i in range(16)]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1:
            out.append(struct.unpack("<f", struct.pack("<f", s1[lane] - s2[lane]))[0])
        elif z: out.append(0.0)
        else: out.append(old[lane])
    return packf(out)

class MaskedReg512DestAbove15Vsubps(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE1, 0x54, 0x4A, 0x5C, 0xCC], 17, ("x", 4), 82, 6), ([0x62, 0xE1, 0x54, 0xCA, 0x5C, 0xCC], 17, ("x", 4), 90, 6), ([0x62, 0x21, 0x5C, 0xC7, 0x5C, 0xFC], 31, ("x", 20), 335, 6), ([0x62, 0xE1, 0x7C, 0x49, 0x5C, 0xC0], 16, ("x", 0), 1, 6), ([0x62, 0x81, 0x54, 0x4A, 0x5C, 0xCF], 17, ("x", 31), 82, 6), ([0x62, 0x21, 0x7C, 0x43, 0x5C, 0xC0], 24, ("x", 16), 259, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vsubps", ("x", a), b, 64, cc, size))
                base = [0x62, 0xE1, 0x54, 0x4A, 0x5C, 0xCC]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE0), (1, 0xE2), (1, 0xE3), (2, 0xD4), (2, 0x50), (2, 0x55), (2, 0x56), (2, 0x57), (3, 0x48), (3, 0x0A), (3, 0x2A), (3, 0x6A), (3, 0x5A), (4, 0x5D), (4, 0x58), (4, 0x00), (4, 0xFF), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFF, 0xAAAA, 0x5555, 0x8001, 0x0FF0, 0x1FFFF, 0xFFFFFFFF]:
                    m = machine(mod, k={2: mask}, zmm={17: packf(OLD) | (0xFF << 512), 5: packf(S1), 4: packf(S2)})
                    m.step(dec(mod, [0x62, 0xE1, 0x54, 0x4A, 0x5C, 0xCC]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: packf(OLD) | (0xFF << 512), 5: packf(S1), 4: packf(S2)})
                    m.step(dec(mod, [0x62, 0xE1, 0x54, 0xCA, 0x5C, 0xCC]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1), hex(mask))
                # alias dest == src1 == src2 (zmm17{k2}, zmm17, zmm17 via src1 17, rm 17)
                m = machine(mod, k={2: 0xB0B0}, zmm={17: packf(S1)})
                m.step(dec(mod, [0x62, 0xA1, 0x74, 0x42, 0x5C, 0xC9]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xB0B0, 0))
                # alias dest == src2 only, zeroing, k7 zmm31
                m = machine(mod, k={7: 0xC0C0}, zmm={31: packf(S2), 20: packf(S1)})
                m.step(dec(mod, [0x62, 0x01, 0x5C, 0xC7, 0x5C, 0xFF]))
                self.assertEqual(m.zmm[31], model(S1, S2, S2, 0xC0C0, 1))
if __name__ == "__main__": unittest.main()
