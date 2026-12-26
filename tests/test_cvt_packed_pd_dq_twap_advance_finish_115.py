import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import twap_advance_115  # noqa: E402
import twap_finish_115  # noqa: E402

MODULES = (twap_advance_115, twap_finish_115)
POISON = 0x112233445566778899AABBCCDDEEFF00


def d64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def run(module, hex_bytes, xmm1):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    row = module.decode(lambda va, count: data[:count], 0)
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    machine.xmm = [POISON] * 16
    machine.memory = None
    machine.xmm[1] = xmm1
    machine.step(row)
    return row, machine.xmm[0]


class CvtPackedPdDqTests(unittest.TestCase):
    def test_decode_family(self):
        cases = {
            "f30fe6c1": ("cvtdq2pd", 8),    # cvtdq2pd xmm0, xmm1
            "f20fe6c1": ("cvtpd2dq", 16),   # cvtpd2dq xmm0, xmm1
            "660fe6c1": ("cvttpd2dq", 16),  # cvttpd2dq xmm0, xmm1
        }
        for module in MODULES:
            for hex_bytes, want in cases.items():
                data = bytes.fromhex(hex_bytes) + b"\x00" * 8
                row = module.decode(lambda va, count: data[:count], 0)
                self.assertEqual((row.op, row.width), want,
                                 (module.__name__, hex_bytes))
            # Bare 0F E6 is #UD and must stay undecodable.
            data = bytes.fromhex("0fe6c1") + b"\x00" * 8
            with self.assertRaises(Exception):
                module.decode(lambda va, count: data[:count], 0)

    def test_cvtdq2pd(self):
        # Low two signed dwords widen exactly; source upper ignored.
        src = 16777217 | (0x80000000 << 32) | (POISON << 64)
        want = d64(16777217.0) | d64(-2147483648.0) << 64
        for module in MODULES:
            _, got = run(module, "f30fe6c1", src & ((1 << 128) - 1))
            self.assertEqual(got, want, module.__name__)

    def test_cvtpd2dq_rounds_ties_even(self):
        src = d64(2.5) | d64(3.5) << 64
        for module in MODULES:
            _, got = run(module, "f20fe6c1", src)
            # Low qword only; bits 127:64 zeroed despite poison dest.
            self.assertEqual(got, 2 | 4 << 32, module.__name__)
        src = d64(2147483648.0) | d64(-2.5) << 64
        for module in MODULES:
            _, got = run(module, "f20fe6c1", src)
            self.assertEqual(got, 0x80000000 | 0xFFFFFFFE << 32,
                             module.__name__)

    def test_cvttpd2dq_truncates(self):
        src = d64(-2.9) | 0x7FF8000000000001 << 64  # -2.9, QNaN
        for module in MODULES:
            _, got = run(module, "660fe6c1", src)
            self.assertEqual(got, 0xFFFFFFFE | 0x80000000 << 32,
                             module.__name__)
        src = d64(2.9) | d64(float("inf")) << 64
        for module in MODULES:
            _, got = run(module, "660fe6c1", src)
            self.assertEqual(got, 2 | 0x80000000 << 32, module.__name__)


if __name__ == "__main__":
    unittest.main()
