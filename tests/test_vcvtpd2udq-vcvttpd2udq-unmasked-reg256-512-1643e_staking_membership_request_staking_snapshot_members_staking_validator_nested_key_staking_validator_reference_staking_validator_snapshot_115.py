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
    data = bytes(raw).ljust(16, b"\x90")
    return mod.decode(lambda va, n: data[va:va + n], 0)

def machine(mod, k=None, zmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 16; m.k = [0] * 8; m.zmm = [0] * 16
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (k or {}).items(): m.k[i] = v
    for i, v in (zmm or {}).items(): m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    return m

def pack32(vals):
    return sum((v & 0xFFFFFFFF) << (32 * i) for i, v in enumerate(vals))

def packd(vals):
    return sum(struct.unpack("<Q", struct.pack("<d", v))[0] << (64 * i) for i, v in enumerate(vals))

class UnmaskedVcvtpd2udq256512Reg(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                r = dec(mod, [0x62, 0xF1, 0xFC, 0x28, 0x79, 0xCA])
                self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                    ("vcvtpd2udq", ("x", 1), ("x", 2), 32, 16, 6))
                r = dec(mod, [0x62, 0xF1, 0xFC, 0x48, 0x79, 0xCA])
                self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                    ("vcvtpd2udq", ("x", 1), ("x", 2), 64, 32, 6))
                r = dec(mod, [0x62, 0x51, 0xFC, 0x28, 0x78, 0xCA])
                self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                    ("vcvttpd2udq", ("x", 9), ("x", 10), 32, 80, 6))
                r = dec(mod, [0x62, 0x51, 0xFC, 0x48, 0x78, 0xFE])
                self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                    ("vcvttpd2udq", ("x", 15), ("x", 14), 64, 96, 6))
                base = [0x62, 0xF1, 0xFC, 0x28, 0x79, 0xCA]
                bad = []
                for idx, val in [(1, 0xE1), (1, 0xF2), (2, 0x7C), (2, 0xFD), (2, 0xFE),
                                 (2, 0xF4), (2, 0xF8), (3, 0x29), (3, 0xA8), (3, 0x38),
                                 (3, 0x20), (3, 0x08), (3, 0x68), (4, 0x7A), (5, 0x08)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # vcvtpd2udq xmm1, ymm2; ties-to-even, bits above 127 zeroed
                src = [0.5, 1.5, 2.5, -1.5]
                old = [0xA0000000 + i for i in range(4)]
                m = machine(mod, zmm={1: pack32(old) | (0xFF << 128), 2: packd(src)})
                m.step(dec(mod, [0x62, 0xF1, 0xFC, 0x28, 0x79, 0xCA]))
                exp = [0, 2, 2, 0xFFFFFFFF]
                self.assertEqual(m.zmm[1], pack32(exp))
                self.assertEqual(m.xmm[1], pack32(exp))
                # vcvtpd2udq ymm1, zmm2; overflow/NaN, bits above 255 zeroed
                src8 = [1.5, -0.4, -0.5, float("nan"), float("inf"), -0.9, 3.7, 4294967295.5]
                m = machine(mod, zmm={1: pack32([0xB0000000 + i for i in range(8)]) | (0xFF << 256), 2: packd(src8)})
                m.step(dec(mod, [0x62, 0xF1, 0xFC, 0x48, 0x79, 0xCA]))
                exp = [2, 0, 0, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 4, 0xFFFFFFFF]
                self.assertEqual(m.zmm[1], pack32(exp))
                self.assertEqual(m.xmm[1], pack32(exp) & ((1 << 128) - 1))
                # vcvttpd2udq xmm9, ymm10; truncating
                src = [0.9, 1.9, -0.9, 4294967295.0]
                m = machine(mod, zmm={9: pack32(old) | (0xFF << 128), 10: packd(src)})
                m.step(dec(mod, [0x62, 0x51, 0xFC, 0x28, 0x78, 0xCA]))
                exp = [0, 1, 0, 0xFFFFFFFF]
                self.assertEqual(m.zmm[9], pack32(exp))
                self.assertEqual(m.xmm[9], pack32(exp))
                # vcvttpd2udq ymm15, zmm14; truncating 512
                src8 = [3.7, -0.9, -0.5, 4294967296.0, 2147483648.5, float("-inf"), 0.49999999999999994, 4294967295.0]
                m = machine(mod, zmm={15: (0xFF << 256), 14: packd(src8)})
                m.step(dec(mod, [0x62, 0x51, 0xFC, 0x48, 0x78, 0xFE]))
                exp = [3, 0, 0, 0xFFFFFFFF, 2147483648, 0xFFFFFFFF, 0, 0xFFFFFFFF]
                self.assertEqual(m.zmm[15], pack32(exp))

if __name__ == "__main__":
    unittest.main()
