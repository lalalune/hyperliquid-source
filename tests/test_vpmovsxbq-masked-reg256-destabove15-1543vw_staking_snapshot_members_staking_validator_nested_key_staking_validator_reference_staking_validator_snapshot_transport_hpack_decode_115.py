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

def machine(mod, k=None, ymm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (ymm or {}).items():
        m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    return m

def packq(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out

SRC = [0x80, 0x7F, 0xFF, 0x01]
SRCVAL = sum(b << (8 * i) for i, b in enumerate(SRC)) | (0xDEADBEEF << 32) | (0x123456789ABCDEF0 << 128)
OLD = [0x1111111111111111, 0x2222222222222222, 0x3333333333333333, 0x4444444444444444]
def model(src, old, mask, z):
    out = []
    for lane in range(4):
        if mask >> lane & 1:
            val = src[lane] - (1 << 8) if src[lane] & 0x80 else src[lane]
            out.append(val & 0xFFFFFFFFFFFFFFFF)
        elif z: out.append(0)
        else: out.append(old[lane])
    return packq(out)

class MaskedReg256DestAbove15Vpmovsxbq(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE2, 0x7D, 0x2A, 0x22, 0xCC], 17, ("x", 4), 2, 6), ([0x62, 0xE2, 0x7D, 0xAA, 0x22, 0xCC], 17, ("x", 4), 10, 6), ([0x62, 0x42, 0x7D, 0x2F, 0x22, 0xFF], 31, ("x", 15), 7, 6), ([0x62, 0xE2, 0x7D, 0x29, 0x22, 0xC0], 16, ("x", 0), 1, 6), ([0x62, 0x82, 0x7D, 0x2A, 0x22, 0xCF], 17, ("x", 31), 2, 6), ([0x62, 0x22, 0x7D, 0x2B, 0x22, 0xC0], 24, ("x", 16), 3, 6), ([0x62, 0x42, 0x7D, 0xAD, 0x22, 0xC9], 25, ("x", 9), 13, 6), ([0x62, 0xA2, 0x7D, 0x2E, 0x22, 0xE1], 20, ("x", 17), 6, 6), ([0x62, 0xA2, 0x7D, 0x2A, 0x22, 0xC9], 17, ("x", 17), 2, 6), ([0x62, 0xE2, 0xFD, 0x2A, 0x22, 0xCC], 17, ("x", 4), 2, 6), ([0x62, 0xE2, 0x7D, 0x22, 0x22, 0xCC], 17, ("x", 4), 2, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpmovsxbq", ("x", a), b, 64, cc, size))
                base = [0x62, 0xE2, 0x7D, 0x2A, 0x22, 0xCC]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (1, 0xE0), (1, 0xE6), (1, 0xEA), (2, 0x75), (2, 0x6D), (2, 0x7C), (2, 0x7E), (2, 0x7F), (3, 0x28), (3, 0x0A), (3, 0x6A), (3, 0x3A), (4, 0x00), (4, 0xFF), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xF, 0xA, 0x5, 0x9, 0x6, 0x1F, 0xFFFFFFFF]:
                    m = machine(mod, k={2: mask}, ymm={17: packq(OLD) | (0xFF << 256), 4: SRCVAL})
                    m.step(dec(mod, [0x62, 0xE2, 0x7D, 0x2A, 0x22, 0xCC]))
                    self.assertEqual(m.zmm[17], model(SRC, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(SRC, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, ymm={17: packq(OLD) | (0xFF << 256), 4: SRCVAL})
                    m.step(dec(mod, [0x62, 0xE2, 0x7D, 0xAA, 0x22, 0xCC]))
                    self.assertEqual(m.zmm[17], model(SRC, OLD, mask, 1), hex(mask))
                alias_old = [(SRCVAL >> (64 * i)) & 0xFFFFFFFFFFFFFFFF for i in range(4)]
                m = machine(mod, k={2: 0xA}, ymm={17: SRCVAL})
                m.step(dec(mod, [0x62, 0xA2, 0x7D, 0x2A, 0x22, 0xC9]))
                self.assertEqual(m.zmm[17], model(SRC, alias_old, 0xA, 0))
                m = machine(mod, k={5: 0x5}, ymm={25: packq(OLD), 9: SRCVAL})
                m.step(dec(mod, [0x62, 0x42, 0x7D, 0xAD, 0x22, 0xC9]))
                self.assertEqual(m.zmm[25], model(SRC, OLD, 0x5, 1))
if __name__ == "__main__": unittest.main()
