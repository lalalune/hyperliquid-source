import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
MODULES = [staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115]

def dec(mod, raw):
    data = bytes(raw).ljust(16, bytes([0x90]))
    return mod.decode(lambda va, n: data[va:va + n], 0)

def machine(mod, k=None, xmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.k = [0] * 8
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (xmm or {}).items(): m.xmm[i] = v
    for i, v in (k or {}).items(): m.k[i] = v
    return m

def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out

SRC1 = [0x1234, 0x8001, 0xFFFF, 0x0001, 0xABCD, 0x5555, 0xAAAA, 0x00FF]
SRC2 = [0x5678, 0x7FFE, 0x0000, 0x8000, 0x1234, 0xAAAA, 0x5555, 0xFF00]
OLD = [0xA001, 0xA002, 0xA003, 0xA004, 0xA005, 0xA006, 0xA007, 0xA008]

def model(src1, src2, old, mask, z, imm):
    count = imm & 15
    out = []
    for i in range(8):
        if mask >> i & 1:
            out.append(((src1[i] << count) | (src2[i] >> (16 - count))) & 0xFFFF)
        elif z: out.append(0)
        else: out.append(old[i])
    return pack(out)

class MaskedRegDestAbove15VpshldwImm8(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE3, 0xDD, 0x0A, 0x70, 0xCD, 0x05], 17, ("x", 5), 4 | 5 << 5 | 2 << 13, 7),
                    ([0x62, 0x23, 0xE5, 0x87, 0x70, 0xFC, 0x0F], 31, ("x", 20), 19 | 15 << 5 | 7 << 13 | 1 << 16, 7),
                    ([0x62, 0xE3, 0xFD, 0x09, 0x70, 0xC0, 0x10], 16, ("x", 0), 0 | 16 << 5 | 1 << 13, 7),
                    ([0x62, 0x03, 0x9D, 0x03, 0x70, 0xC7, 0x11], 24, ("x", 31), 28 | 17 << 5 | 3 << 13, 7),
                    ([0x62, 0x43, 0xBD, 0x8D, 0x70, 0xC8, 0xFF], 25, ("x", 8), 8 | 255 << 5 | 5 << 13 | 1 << 16, 7),
                    ([0x62, 0xA3, 0xFD, 0x06, 0x70, 0xE0, 0x00], 20, ("x", 16), 16 | 0 << 5 | 6 << 13, 7),
                    ([0x62, 0xE3, 0xDD, 0x02, 0x70, 0xCC, 0x05], 17, ("x", 4), 20 | 5 << 5 | 2 << 13, 7),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpshldw", ("x", a), b, 16, cc, size))
                base = [0x62, 0xE3, 0xDD, 0x0A, 0x70, 0xCD, 0x05]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE2), (1, 0xE1), (1, 0xE0), (1, 0xE7), (1, 0xEB),
                                 (2, 0x5D), (2, 0xDC), (2, 0xDE), (2, 0xDF), (2, 0xD9),
                                 (3, 0x28), (3, 0x48), (3, 0x68), (3, 0x18), (3, 0x08), (3, 0x00),
                                 (4, 0x71), (4, 0x6F),
                                 (5, 0x4D), (5, 0x0D), (5, 0x8D)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in range(256):
                    m = machine(mod, k={2: mask}, xmm={17: pack(OLD), 4: pack(SRC1), 5: pack(SRC2)})
                    m.step(dec(mod, [0x62, 0xE3, 0xDD, 0x0A, 0x70, 0xCD, 0x05]))
                    self.assertEqual(m.xmm[17], model(SRC1, SRC2, OLD, mask, 0, 5), mask)
                    m = machine(mod, k={2: mask}, xmm={17: pack(OLD), 4: pack(SRC1), 5: pack(SRC2)})
                    m.step(dec(mod, [0x62, 0xE3, 0xDD, 0x8A, 0x70, 0xCD, 0x05]))
                    self.assertEqual(m.xmm[17], model(SRC1, SRC2, OLD, mask, 1, 5), mask)
                for imm in (0, 1, 15, 16, 17, 255):
                    raw = [0x62, 0xE3, 0xDD, 0x0A, 0x70, 0xCD, imm]
                    m = machine(mod, k={2: 0xFF}, xmm={17: pack(OLD), 4: pack(SRC1), 5: pack(SRC2)})
                    m.step(dec(mod, raw))
                    self.assertEqual(m.xmm[17], model(SRC1, SRC2, OLD, 0xFF, 0, imm), imm)
                m = machine(mod, k={2: 0xAA}, xmm={17: pack(SRC1), 5: pack(SRC2)})
                m.step(dec(mod, [0x62, 0xE3, 0xF5, 0x02, 0x70, 0xCD, 0x05]))
                self.assertEqual(m.xmm[17], model(SRC1, SRC2, SRC1, 0xAA, 0, 5))
                m = machine(mod, k={5: 0x0F}, xmm={25: pack(OLD), 8: pack(SRC1)})
                m.step(dec(mod, [0x62, 0x43, 0xBD, 0x8D, 0x70, 0xC8, 0xFF]))
                self.assertEqual(m.xmm[25], model(SRC1, SRC1, OLD, 0x0F, 1, 255))
if __name__ == "__main__": unittest.main()
