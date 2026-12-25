import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import oi_cap_predicate_115  # noqa: E402
import oi_price_gate_115  # noqa: E402
import twap_advance_115  # noqa: E402
import twap_slice_115  # noqa: E402

MOD_MAP = {'oi_cap_predicate_115': oi_cap_predicate_115, 'oi_price_gate_115': oi_price_gate_115, 'twap_advance_115': twap_advance_115, 'twap_slice_115': twap_slice_115}


def _reader(raw):
    buf = bytes(raw) + b"\x90" * 16
    return lambda va, n: buf[va - 0x1000:va - 0x1000 + n]


class TestX86EmulatorFixes(unittest.TestCase):
    def test_66_f2_0f_scalar_arith_precedence(self):
        for name in ('oi_cap_predicate_115', 'oi_price_gate_115', 'twap_advance_115', 'twap_slice_115'):
            mod = MOD_MAP[name]
            row = mod.decode(_reader(b"\x66\xf2\x0f\x58\xc1"), 0x1000)
            self.assertEqual(row.op, "addsd", name)
            self.assertEqual(row.width, 8, name)

    def test_66_f2_0f_70_pshuflw_precedence(self):
        for name in ('oi_cap_predicate_115', 'oi_price_gate_115'):
            mod = MOD_MAP[name]
            row = mod.decode(_reader(b"\x66\xf2\x0f\x70\xc1\x1b"), 0x1000)
            self.assertEqual(row.op, "pshuflw", name)
            self.assertEqual(row.target, 0x1B, name)
            self.assertEqual(row.width, 16, name)

    def test_f6_f7_slash1_test_alias(self):
        for name in ('oi_cap_predicate_115', 'oi_price_gate_115', 'twap_advance_115', 'twap_slice_115'):
            mod = MOD_MAP[name]
            row8 = mod.decode(_reader(b"\xf6\xc8\x5a"), 0x1000)
            self.assertEqual(row8.op, "test", name)
            self.assertEqual(row8.width, 1, name)
            self.assertEqual(row8.b, ("i", 0x5A), name)
            row32 = mod.decode(_reader(b"\xf7\xc8\x78\x56\x34\x12"), 0x1000)
            self.assertEqual(row32.op, "test", name)
            self.assertEqual(row32.width, 4, name)
            self.assertEqual(row32.b, ("i", 0x12345678), name)

if __name__ == "__main__":
    unittest.main()
