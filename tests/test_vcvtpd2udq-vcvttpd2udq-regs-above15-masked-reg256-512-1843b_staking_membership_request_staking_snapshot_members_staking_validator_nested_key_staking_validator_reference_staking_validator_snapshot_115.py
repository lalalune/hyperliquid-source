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
    m.regs = [0] * 16; m.xmm = [0] * 32; m.k = [0] * 8; m.zmm = [0] * 32
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (k or {}).items(): m.k[i] = v
    for i, v in (zmm or {}).items(): m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    return m

def pack32(vals):
    return sum((v & 0xFFFFFFFF) << (32 * i) for i, v in enumerate(vals))

def packd(vals):
    return sum(struct.unpack("<Q", struct.pack("<d", v))[0] << (64 * i) for i, v in enumerate(vals))

class RegsAbove15MaskedVcvtpd2udq256512Reg(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xA1, 0xFC, 0x2A, 0x79, 0xCA], "vcvtpd2udq", 17, 18, 32, 18),
                    ([0x62, 0xA1, 0xFC, 0xCA, 0x79, 0xCA], "vcvtpd2udq", 17, 18, 64, 42),
                    ([0x62, 0x01, 0xFC, 0x2B, 0x78, 0xCA], "vcvttpd2udq", 25, 26, 32, 83),
                    ([0x62, 0xE1, 0xFC, 0x49, 0x79, 0xCA], "vcvtpd2udq", 17, 2, 64, 33),
                    ([0x62, 0xB1, 0xFC, 0x2C, 0x78, 0xCA], "vcvttpd2udq", 1, 18, 32, 84),
                    ([0x62, 0x01, 0xFC, 0xCF, 0x79, 0xCA], "vcvtpd2udq", 25, 26, 64, 47),
                ]
                for raw, op, a, b, width, cc in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        (op, ("x", a), ("x", b), width, cc, 6))
                base = [0x62, 0xA1, 0xFC, 0xCA, 0x79, 0xCA]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xA2), (2, 0xFD), (2, 0x7C), (2, 0xF4),
                                 (2, 0xF8), (3, 0x8A), (3, 0xEA), (3, 0xDA), (3, 0xC2),
                                 (3, 0xC8), (3, 0x48), (4, 0x7A), (5, 0x0A)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                old = [0xA0000000 + i for i in range(8)]
                # vcvtpd2udq xmm17{k2}, ymm18; mask 0101 merging, bits above 127 zeroed
                m = machine(mod, k={2: 0x5}, zmm={17: pack32(old[:4]) | (0xFF << 128), 18: packd([0.5, 1.5, 2.5, -1.5])})
                m.step(dec(mod, [0x62, 0xA1, 0xFC, 0x2A, 0x79, 0xCA]))
                exp = [0, old[1], 2, old[3]]
                self.assertEqual(m.zmm[17], pack32(exp))
                self.assertEqual(m.xmm[17], pack32(exp))
                # zeroing vcvtpd2udq ymm17{k2}{z}, zmm18; mask 0xA5, bits above 255 zeroed
                src8 = [0.5, 1.5, 2.5, -1.5, 4294967295.5, float("inf"), -0.4, 7.9]
                m = machine(mod, k={2: 0xA5}, zmm={17: pack32(old) | (0xFF << 256), 18: packd(src8)})
                m.step(dec(mod, [0x62, 0xA1, 0xFC, 0xCA, 0x79, 0xCA]))
                exp = [0, 0, 2, 0, 0, 0xFFFFFFFF, 0, 8]
                self.assertEqual(m.zmm[17], pack32(exp))
                self.assertEqual(m.xmm[17], pack32(exp) & ((1 << 128) - 1))
                # vcvttpd2udq xmm25{k3}, ymm26; mask 0101 truncating merging
                m = machine(mod, k={3: 0x5}, zmm={25: pack32(old[:4]) | (0xFF << 128), 26: packd([0.9, 1.9, -0.9, 4294967295.0])})
                m.step(dec(mod, [0x62, 0x01, 0xFC, 0x2B, 0x78, 0xCA]))
                self.assertEqual(m.zmm[25], pack32([0, old[1], 0, old[3]]))
                # destination-only vcvtpd2udq ymm17{k1}, zmm2; mask 0x81 merging
                m = machine(mod, k={1: 0x81}, zmm={17: pack32(old), 2: packd([1.5] + [9.0] * 6 + [4294967295.5])})
                m.step(dec(mod, [0x62, 0xE1, 0xFC, 0x49, 0x79, 0xCA]))
                self.assertEqual(m.zmm[17], pack32([2] + old[1:7] + [0xFFFFFFFF]))
                # source-only vcvttpd2udq xmm1{k4}, ymm18; mask 1111
                m = machine(mod, k={4: 0xF}, zmm={1: pack32(old[:4]), 18: packd([0.9, 1.9, -0.9, 4294967295.0])})
                m.step(dec(mod, [0x62, 0xB1, 0xFC, 0x2C, 0x78, 0xCA]))
                self.assertEqual(m.zmm[1], pack32([0, 1, 0, 0xFFFFFFFF]))
                # aliasing vcvtpd2udq xmm17{k2}, ymm17 snapshot exact
                src = [0.5, 1.5, 2.5, -1.5]
                m = machine(mod, k={2: 0x5}, zmm={17: packd(src)})
                m.step(dec(mod, [0x62, 0xA1, 0xFC, 0x2A, 0x79, 0xC9]))
                high = lambda v: struct.unpack("<I", struct.pack("<d", v)[4:])[0]
                self.assertEqual(m.zmm[17], pack32([0, high(0.5), 2, high(1.5)]))

if __name__ == "__main__":
    unittest.main()
