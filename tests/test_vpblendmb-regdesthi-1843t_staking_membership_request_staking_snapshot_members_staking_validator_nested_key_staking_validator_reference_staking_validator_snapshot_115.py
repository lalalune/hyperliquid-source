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
        out |= (v & 0xFF) << (8 * i)
    return out

def model(a_vals, b_vals, mask):
    return pack([b if mask >> i & 1 else a for i, (a, b) in enumerate(zip(a_vals, b_vals))])

class MaskedRegDestHiVpblendmb(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0x65, 0x0A, 0x66, 0xE5], 20, ("x", 5), 3 | 2 << 5, 6),
                    ([0x62, 0xC2, 0x7D, 0x0F, 0x66, 0xC3], 16, ("x", 11), 0 | 7 << 5, 6),
                    ([0x62, 0x22, 0x05, 0x09, 0x66, 0xFB], 31, ("x", 19), 15 | 1 << 5, 6),
                    ([0x62, 0x02, 0x6D, 0x0B, 0x66, 0xC3], 24, ("x", 27), 2 | 3 << 5, 6),
                    ([0x62, 0x82, 0x6D, 0x09, 0x66, 0xCF], 17, ("x", 31), 2 | 1 << 5, 6),
                    ([0x62, 0xE2, 0x35, 0x0D, 0x66, 0xF8], 23, ("x", 0), 9 | 5 << 5, 6),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpblendmb", ("x", a), b, 16, cc, size))
                base = [0x62, 0xE2, 0x65, 0x0A, 0x66, 0xE5]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE1), (1, 0xE3), (1, 0xE0), (1, 0xE6), (1, 0xEA),
                                 (2, 0xE5), (2, 0x61), (2, 0x64), (2, 0x66), (2, 0x67),
                                 (3, 0x8A), (3, 0x2A), (3, 0x4A), (3, 0x6A), (3, 0x1A), (3, 0x02), (3, 0x08),
                                 (4, 0x65), (4, 0x64), (4, 0x67),
                                 (5, 0x65), (5, 0x25), (5, 0xA5)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                a_vals = [0xA0 + i for i in range(16)]
                b_vals = [0x50 + i for i in range(16)]
                for mask in [0, 0xFFFF, 0x5555, 0xAAAA, 0x8001, 0x00FF, 0xFF00, 1, 0x8000]:
                    m = machine(mod, k={2: mask},
                                xmm={3: pack(a_vals), 5: pack(b_vals), 20: (1 << 128) - 1})
                    m.step(dec(mod, [0x62, 0xE2, 0x65, 0x0A, 0x66, 0xE5]))
                    self.assertEqual(m.xmm[20], model(a_vals, b_vals, mask), mask)
                m = machine(mod, k={2: 0x5555}, xmm={3: pack(a_vals), 20: pack(b_vals)})
                m.step(dec(mod, [0x62, 0xA2, 0x65, 0x0A, 0x66, 0xE4]))
                self.assertEqual(m.xmm[20], model(a_vals, b_vals, 0x5555))
                m = machine(mod, k={7: 0x8001}, xmm={0: pack(a_vals), 11: pack(b_vals)})
                m.step(dec(mod, [0x62, 0xC2, 0x7D, 0x0F, 0x66, 0xC3]))
                self.assertEqual(m.xmm[16], model(a_vals, b_vals, 0x8001))
                m = machine(mod, k={1: 0x00FF}, xmm={15: pack(a_vals), 19: pack(b_vals)})
                m.step(dec(mod, [0x62, 0x22, 0x05, 0x09, 0x66, 0xFB]))
                self.assertEqual(m.xmm[31], model(a_vals, b_vals, 0x00FF))
                m = machine(mod, k={3: 0xAAAA}, xmm={2: pack(a_vals), 27: pack(b_vals)})
                m.step(dec(mod, [0x62, 0x02, 0x6D, 0x0B, 0x66, 0xC3]))
                self.assertEqual(m.xmm[24], model(a_vals, b_vals, 0xAAAA))
if __name__ == "__main__":
    unittest.main()
