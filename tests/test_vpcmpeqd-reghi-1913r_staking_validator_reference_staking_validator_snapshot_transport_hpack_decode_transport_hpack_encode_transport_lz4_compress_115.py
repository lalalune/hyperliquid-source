import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
import transport_hpack_encode_115  # noqa: E402
import transport_lz4_compress_115  # noqa: E402
MODULES = [staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115, transport_hpack_encode_115, transport_lz4_compress_115]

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
        out |= (v & 0xFFFFFFFF) << (32 * i)
    return out

def model(a_vals, b_vals, mask):
    result = 0
    for i, (a, b) in enumerate(zip(a_vals, b_vals)):
        if a == b:
            result |= 1 << i
    return result & mask & 0xF

class MaskedRegSrc1HiVpcmpeqd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xF1, 0x5D, 0x02, 0x76, 0xCB], 1, ("x", 3), 20 | 2 << 5, 6),
                    ([0x62, 0xD1, 0x7D, 0x07, 0x76, 0xDB], 3, ("x", 11), 16 | 7 << 5, 6),
                    ([0x62, 0xB1, 0x05, 0x01, 0x76, 0xFB], 7, ("x", 19), 31 | 1 << 5, 6),
                    ([0x62, 0x91, 0x5D, 0x03, 0x76, 0xD3], 2, ("x", 27), 20 | 3 << 5, 6),
                    ([0x62, 0x91, 0x5D, 0x02, 0x76, 0xCF], 1, ("x", 31), 20 | 2 << 5, 6),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpcmpeqd", ("k", a), b, 16, cc, size))
                base = [0x62, 0xF1, 0x5D, 0x02, 0x76, 0xCB]
                bad = []
                for idx, val in [(1, 0x71), (1, 0xE1), (1, 0xF9), (1, 0xF2), (1, 0xF0), (1, 0xF3),
                                 (2, 0xDD), (2, 0x59), (2, 0x5C), (2, 0x5E), (2, 0x5F),
                                 (3, 0x82), (3, 0x22), (3, 0x42), (3, 0x12), (3, 0x0A), (3, 0x00),
                                 (4, 0x77), (4, 0x75), (4, 0x74),
                                 (5, 0x0B), (5, 0x4B), (5, 0x8B)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                a_vals = [0xFFFFFFFF, 7, 0x80000000, 42]
                b_vals = [1, 7, 0x80000000, 43]
                for mask in [0, 1, 5, 0x5555, 0x8000, 0xFF00, 0xFFFF]:
                    m = machine(mod, k={1: 0xFFFF, 2: mask},
                                xmm={20: pack(a_vals), 3: pack(b_vals)})
                    m.step(dec(mod, [0x62, 0xF1, 0x5D, 0x02, 0x76, 0xCB]))
                    self.assertEqual(m.k[1], model(a_vals, b_vals, mask), mask)
                for preset in [0, 1, 5, 0x5555, 0xAAAA, 0xFFFF]:
                    m = machine(mod, k={1: preset},
                                xmm={20: pack(a_vals), 3: pack(b_vals)})
                    m.step(dec(mod, [0x62, 0xF1, 0x5D, 0x01, 0x76, 0xCB]))
                    self.assertEqual(m.k[1], model(a_vals, b_vals, preset), preset)
                a2 = [0, 0xFFFFFFFF, 0x7FFFFFFF, 0x80000000]
                for b2 in [a2, [1, 0xFFFFFFFF, 0x7FFFFFFF, 0], [0, 0, 0, 0]]:
                    m = machine(mod, k={2: 0xFFFF}, xmm={20: pack(a2), 27: pack(b2)})
                    m.step(dec(mod, [0x62, 0x91, 0x5D, 0x02, 0x76, 0xD3]))
                    self.assertEqual(m.k[2], model(a2, b2, 0xFFFF))
                m = machine(mod, k={7: 0x5555}, xmm={16: pack(a_vals), 11: pack(b_vals)})
                m.step(dec(mod, [0x62, 0xD1, 0x7D, 0x07, 0x76, 0xDB]))
                self.assertEqual(m.k[3], model(a_vals, b_vals, 0x5555))
                m = machine(mod, k={1: 0x8000}, xmm={31: pack(a_vals), 19: pack(b_vals)})
                m.step(dec(mod, [0x62, 0xB1, 0x05, 0x01, 0x76, 0xFB]))
                self.assertEqual(m.k[7], model(a_vals, b_vals, 0x8000))
if __name__ == "__main__":
    unittest.main()
