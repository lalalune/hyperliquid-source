"""reference_bytes must agree with write_str/mp_array at the wide MessagePack forms."""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import risk_outcome_set_115 as tool  # noqa: E402


def rec(settle=b"s"):
    return dict(outcome=1, settle=settle, details=b"d", name=b"n", desc=b"x", s1=b"a", s2=b"b")


class ReferenceWideFormsTest(unittest.TestCase):
    def test_long_string_uses_str32_and_matches_record_model(self):
        r = rec(settle=b"x" * 70000)
        out = tool.reference_bytes([r], 0, 0, "226")
        # array(1), fixmap(5), outcome 1, then str32 header for settleFraction
        self.assertEqual(out[:9], b"\x91\x95\x01\xdb\x00\x01\x11\x70x")
        vec = tool.VecSim(200000, 0, [])
        self.assertTrue(tool.record_model(tool.Run(None, []), vec, r, b"\x00" * 5, "226"))
        self.assertEqual(bytes(vec.out), out[1:])

    def test_many_records_use_array32(self):
        out = tool.reference_bytes([rec()] * 70000, 0, 0, "226")
        self.assertEqual(out[:5], tool.mp_array(70000))
        self.assertEqual(out[:5], b"\xdd\x00\x01\x11\x70")


if __name__ == "__main__":
    unittest.main()
