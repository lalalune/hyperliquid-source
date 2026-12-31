import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_listed_set115  # noqa: E402
import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
MODULES = [staking_listed_set115, staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115]

class FakeMemory:
    def __init__(self): self.mem = {}
    def write(self, addr, count, value):
        for i in range(count): self.mem[addr + i] = (value >> (8 * i)) & 0xFF
    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0) for i in range(count)), "little")

def dec(mod, raw):
    data = bytes(raw).ljust(16, bytes([0x90]))
    return mod.decode(lambda va, n: data[va:va + n], 0)

def machine(mod, k=None, ymm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (ymm or {}).items():
        m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    return m

def packf(vals):
    out = 0
    for i, v in enumerate(vals): out |= struct.unpack("<I", struct.pack("<f", v))[0] << (32 * i)
    return out

def packd(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out

SRC = [0.0, 1.5, 2.5, -1.5, 3.4, -3.6, float("inf"), float("nan")]
SRC2 = [-2.5, 0.5, -0.5, 2147483648.0, -2147483648.0, 123456.75, -0.4, 7.5]
OLD = [0x40 + i for i in range(8)]
def conv(f):
    if f != f or f in (float("inf"), float("-inf")): return 0x80000000
    r = round(f)
    return r & 0xFFFFFFFF if -2147483648 <= r <= 2147483647 else 0x80000000
def model(src, old, mask, z):
    return packd([conv(src[i]) if mask >> i & 1 else (0 if z else old[i]) for i in range(8)])

class MaskedReg256DestAbove15Vcvtps2dq(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE1, 0x7D, 0x2A, 0x5B, 0xCC], 17, ("x", 4), 2, 6), ([0x62, 0x21, 0x7D, 0xAF, 0x5B, 0xFC], 31, ("x", 20), 7 | 1 << 3, 6), ([0x62, 0xE1, 0x7D, 0x29, 0x5B, 0xC0], 16, ("x", 0), 1, 6), ([0x62, 0xE1, 0x7D, 0xAA, 0x5B, 0xCC], 17, ("x", 4), 2 | 1 << 3, 6), ([0x62, 0x81, 0x7D, 0x2A, 0x5B, 0xCF], 17, ("x", 31), 2, 6), ([0x62, 0x21, 0x7D, 0x2B, 0x5B, 0xC0], 24, ("x", 16), 3, 6), ([0x62, 0x41, 0x7D, 0xAD, 0x5B, 0xC9], 25, ("x", 9), 5 | 1 << 3, 6), ([0x62, 0xA1, 0x7D, 0x2E, 0x5B, 0xE1], 20, ("x", 17), 6, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vcvtps2dq", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE1, 0x7D, 0x2A, 0x5B, 0xCC]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE3), (1, 0xE0), (1, 0xE5), (1, 0xE9), (2, 0xFD), (2, 0x7E), (2, 0x7C), (2, 0x7F), (2, 0x75), (2, 0x79), (2, 0x6D), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x28), (3, 0x22), (4, 0x5A), (4, 0x5C), (4, 0x00), (4, 0xFF), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    for src in (SRC, SRC2):
                        m = machine(mod, k={2: mask}, ymm={17: packd(OLD) | (0xFF << 256), 4: packf(src)})
                        m.step(dec(mod, [0x62, 0xE1, 0x7D, 0x2A, 0x5B, 0xCC]))
                        self.assertEqual(m.zmm[17], model(src, OLD, mask, 0), hex(mask))
                        self.assertEqual(m.xmm[17], model(src, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                        m = machine(mod, k={2: mask}, ymm={17: packd(OLD) | (0xFF << 256), 4: packf(src)})
                        m.step(dec(mod, [0x62, 0xE1, 0x7D, 0xAA, 0x5B, 0xCC]))
                        self.assertEqual(m.zmm[17], model(src, OLD, mask, 1), hex(mask))
                # rounding to nearest even, not truncation: 1.5->2, 2.5->2, -1.5->-2
                m = machine(mod, k={2: 0xFF}, ymm={17: packd(OLD), 4: packf(SRC)})
                m.step(dec(mod, [0x62, 0xE1, 0x7D, 0x2A, 0x5B, 0xCC]))
                self.assertEqual([(m.zmm[17] >> (32 * i)) & 0xFFFFFFFF for i in range(8)],
                    [0, 2, 2, 0xFFFFFFFE, 3, 0xFFFFFFFC, 0x80000000, 0x80000000])
                # destination aliasing source: read before write
                m = machine(mod, k={2: 0xAA}, ymm={17: packf(SRC)})
                m.step(dec(mod, [0x62, 0xA1, 0x7D, 0x2A, 0x5B, 0xC9]))
                oldf = [struct.unpack("<I", struct.pack("<f", v))[0] for v in SRC]
                self.assertEqual(m.zmm[17], model(SRC, oldf, 0xAA, 0))
                m = machine(mod, k={5: 0x81}, ymm={25: packd(OLD), 9: packf(SRC2)})
                m.step(dec(mod, [0x62, 0x41, 0x7D, 0xAD, 0x5B, 0xC9]))
                self.assertEqual(m.zmm[25], model(SRC2, OLD, 0x81, 1))
if __name__ == "__main__": unittest.main()
