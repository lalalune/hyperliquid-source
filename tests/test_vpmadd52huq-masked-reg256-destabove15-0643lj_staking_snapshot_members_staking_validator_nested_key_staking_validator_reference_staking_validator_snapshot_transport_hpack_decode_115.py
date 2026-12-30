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

LOW52 = (1 << 52) - 1
SRC1_Q = [(0xABC << 52) | LOW52, 0x123456789ABCD, 0xFFF0000000000002, 1 << 51]
SRC2_Q = [(0x123 << 52) | LOW52, 0xFEDCBA9876543, 3, 4]
OLD_Q = [0xFFFFFFFFFFFFFFFF, 0x0123456789ABCDEF, (1 << 64) - 3, 0xDEADBEEFCAFEBABE]
SRC1 = packq(SRC1_Q)
SRC2 = packq(SRC2_Q)
OLD = packq(OLD_Q)
def model(src1_q, src2_q, old_q, mask, z):
    out = []
    for i in range(4):
        if mask >> i & 1:
            product = (((src1_q[i] & LOW52) * (src2_q[i] & LOW52)) >> 52) & LOW52
            out.append((old_q[i] + product) & 0xFFFFFFFFFFFFFFFF)
        elif z: out.append(0)
        else: out.append(old_q[i])
    return packq(out)

class MaskedReg256DestAbove15Vpmadd52huq(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE2, 0xE5, 0x2A, 0xB5, 0xCC], 17, ("x", 4), 3 | 2 << 5, 6), ([0x62, 0x22, 0xE5, 0xA7, 0xB5, 0xFC], 31, ("x", 20), 19 | 7 << 5 | 1 << 8, 6), ([0x62, 0xE2, 0xFD, 0x29, 0xB5, 0xC0], 16, ("x", 0), 0 | 1 << 5, 6), ([0x62, 0xE2, 0xE5, 0xAA, 0xB5, 0xCC], 17, ("x", 4), 3 | 2 << 5 | 1 << 8, 6), ([0x62, 0x82, 0x9D, 0x22, 0xB5, 0xCF], 17, ("x", 31), 28 | 2 << 5, 6), ([0x62, 0x22, 0x85, 0x2B, 0xB5, 0xC0], 24, ("x", 16), 15 | 3 << 5, 6), ([0x62, 0x42, 0xBD, 0xAD, 0xB5, 0xC9], 25, ("x", 9), 8 | 5 << 5 | 1 << 8, 6), ([0x62, 0xA2, 0x85, 0x26, 0xB5, 0xE1], 20, ("x", 17), 31 | 6 << 5, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpmadd52huq", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE2, 0xE5, 0x2A, 0xB5, 0xCC]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (1, 0xE0), (1, 0xE6), (1, 0xEA), (2, 0x65), (2, 0xE1), (2, 0xE4), (2, 0xE6), (2, 0xE7), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x28), (4, 0xFF), (4, 0x00), (4, 0xB4), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xF, 0xA, 0x5, 0x8, 0x1, 0x9, 0x6, 0xC, 0x3, 0xE, 0x7, 0x1F, 0xFFFFFFF0]:
                    m = machine(mod, k={2: mask}, ymm={17: OLD | (0xFF << 256), 3: SRC1, 4: SRC2})
                    m.step(dec(mod, [0x62, 0xE2, 0xE5, 0x2A, 0xB5, 0xCC]))
                    self.assertEqual(m.zmm[17], model(SRC1_Q, SRC2_Q, OLD_Q, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(SRC1_Q, SRC2_Q, OLD_Q, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, ymm={17: OLD | (0xFF << 256), 3: SRC1, 4: SRC2})
                    m.step(dec(mod, [0x62, 0xE2, 0xE5, 0xAA, 0xB5, 0xCC]))
                    self.assertEqual(m.zmm[17], model(SRC1_Q, SRC2_Q, OLD_Q, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xF}, ymm={17: OLD, 3: SRC1, 4: SRC2})
                m.step(dec(mod, [0x62, 0xE2, 0xE5, 0x2A, 0xB5, 0xCC]))
                # q0: (2^52-1)^2 high52 = 2^52-2, old 2^64-1 wraps to 2^52-3; high src bits ignored
                self.assertEqual(m.zmm[17] & 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFD)
                self.assertEqual((m.zmm[17] >> 64) & 0xFFFFFFFFFFFFFFFF, 0x12467618A5945C5)
                # q2: 2*3=6, high52 = 0, accumulator unchanged at 2^64-3
                self.assertEqual((m.zmm[17] >> 128) & 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFD)
                # q3: (2^51)*4 = 2^53, high52 = 2, accumulator plus 2
                self.assertEqual((m.zmm[17] >> 192) & 0xFFFFFFFFFFFFFFFF, 0xDEADBEEFCAFEBAC0)
                # destination aliasing src1 (accumulator is also src1)
                m = machine(mod, k={2: 0xA}, ymm={17: SRC1, 4: SRC2})
                m.step(dec(mod, [0x62, 0xE2, 0xF5, 0x22, 0xB5, 0xCC]))
                self.assertEqual(m.zmm[17], model(SRC1_Q, SRC2_Q, SRC1_Q, 0xA, 0))
                # destination aliasing src2
                m = machine(mod, k={2: 0x5}, ymm={17: SRC2, 3: SRC1})
                m.step(dec(mod, [0x62, 0xA2, 0xE5, 0x2A, 0xB5, 0xC9]))
                self.assertEqual(m.zmm[17], model(SRC1_Q, SRC2_Q, SRC2_Q, 0x5, 0))
                # destination aliasing both sources
                m = machine(mod, k={2: 0xF}, ymm={17: SRC1})
                m.step(dec(mod, [0x62, 0xA2, 0xF5, 0x22, 0xB5, 0xC9]))
                self.assertEqual(m.zmm[17], model(SRC1_Q, SRC1_Q, SRC1_Q, 0xF, 0))
                m = machine(mod, k={5: 0x9}, ymm={25: OLD, 8: SRC1, 9: SRC2})
                m.step(dec(mod, [0x62, 0x42, 0xBD, 0xAD, 0xB5, 0xC9]))
                self.assertEqual(m.zmm[25], model(SRC1_Q, SRC2_Q, OLD_Q, 0x9, 1))
if __name__ == "__main__": unittest.main()
