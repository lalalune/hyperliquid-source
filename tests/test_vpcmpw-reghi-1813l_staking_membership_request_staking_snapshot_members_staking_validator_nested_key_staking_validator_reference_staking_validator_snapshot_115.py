import struct, sys, unittest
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
    m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (xmm or {}).items(): m.xmm[i] = v
    for i, v in (k or {}).items(): m.k[i] = v
    return m

def pack(vals):
    out = 0
    for i, v in enumerate(vals):
        out |= (v & 0xFFFF) << (16 * i)
    return out

def model(a_vals, b_vals, imm, mask):
    pred = imm & 7
    result = 0
    for i, (a, b) in enumerate(zip(a_vals, b_vals)):
        a -= 1 << 16 if a >> 15 else 0
        b -= 1 << 16 if b >> 15 else 0
        hit = (a == b, a < b, a <= b, False, a != b,
               not a < b, not a <= b, True)[pred]
        if hit:
            result |= 1 << i
    return result & mask & 0xFF

class MaskedRegSrc1HiVpcmpw(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xF3, 0xDD, 0x02, 0x3F, 0xCB, 0x01], 1, ("x", 3), 20 | 2 << 5 | 1 << 8, 7),
                    ([0x62, 0xD3, 0xFD, 0x07, 0x3F, 0xDB, 0x00], 3, ("x", 11), 16 | 7 << 5, 7),
                    ([0x62, 0xB3, 0x85, 0x01, 0x3F, 0xFB, 0x07], 7, ("x", 19), 31 | 1 << 5 | 7 << 8, 7),
                    ([0x62, 0x93, 0xDD, 0x03, 0x3F, 0xD3, 0x02], 2, ("x", 27), 20 | 3 << 5 | 2 << 8, 7),
                    ([0x62, 0x93, 0xDD, 0x02, 0x3F, 0xCF, 0x04], 1, ("x", 31), 20 | 2 << 5 | 4 << 8, 7),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpcmpw", ("k", a), b, 16, cc, size))
                base = [0x62, 0xF3, 0xDD, 0x02, 0x3F, 0xCB, 0x01]
                bad = []
                for idx, val in [(1, 0x73), (1, 0xE3), (1, 0xFB), (1, 0xF2), (1, 0xF1), (1, 0xF0),
                                 (2, 0x5D), (2, 0xD9), (2, 0xDC), (2, 0xDE), (2, 0xDF),
                                 (3, 0x82), (3, 0x22), (3, 0x42), (3, 0x12), (3, 0x0A), (3, 0x00),
                                 (4, 0x3E), (4, 0x1F), (4, 0x20),
                                 (5, 0x48), (5, 0x08), (5, 0x88)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                a_vals = [0xFFFF, 7, 0x8000, 0x7FFF, 0, 5, 0xFFFB, 100]
                b_vals = [1, 7, 0x7FFF, 0x8000, 0, 6, 0xFFFA, 99]
                for imm in list(range(8)) + [9, 0xFF, 0x40]:
                    for mask in [0, 1, 2, 3, 0x55, 0xAA, 0xFF, 0x1FF]:
                        m = machine(mod, k={1: 0xFFFF, 2: mask},
                                    xmm={20: pack(a_vals), 3: pack(b_vals)})
                        m.step(dec(mod, [0x62, 0xF3, 0xDD, 0x02, 0x3F, 0xCB, imm]))
                        self.assertEqual(m.k[1], model(a_vals, b_vals, imm, mask),
                                         (imm, mask))
                a2 = [0x8000, 0x7FFF, 0xFFFF, 0, 1, 0xFFFE, 12345, 0xCFC7]
                b2 = [0x7FFF, 0x8000, 0, 0xFFFF, 0xFFFE, 1, 0xCFC7, 12345]
                for imm in range(8):
                    for preset in list(range(16)) + [0x55, 0xAA, 0xFF, 0xFFFF]:
                        m = machine(mod, k={1: preset},
                                    xmm={20: pack(a2), 3: pack(b2)})
                        m.step(dec(mod, [0x62, 0xF3, 0xDD, 0x01, 0x3F, 0xCB, imm]))
                        self.assertEqual(m.k[1], model(a2, b2, imm, preset),
                                         (imm, preset))
                m = machine(mod, k={2: 3}, xmm={20: pack(a_vals), 27: pack(b_vals)})
                m.step(dec(mod, [0x62, 0x93, 0xDD, 0x02, 0x3F, 0xD3, 0]))
                self.assertEqual(m.k[2], model(a_vals, b_vals, 0, 3))
                m = machine(mod, k={7: 0x3}, xmm={16: pack(a_vals), 11: pack(b_vals)})
                m.step(dec(mod, [0x62, 0xD3, 0xFD, 0x07, 0x3F, 0xDB, 0]))
                self.assertEqual(m.k[3], model(a_vals, b_vals, 0, 0x3))
                m = machine(mod, k={1: 0x2}, xmm={31: pack(a_vals), 19: pack(b_vals)})
                m.step(dec(mod, [0x62, 0xB3, 0x85, 0x01, 0x3F, 0xFB, 7]))
                self.assertEqual(m.k[7], model(a_vals, b_vals, 7, 0x2))
if __name__ == "__main__":
    unittest.main()
