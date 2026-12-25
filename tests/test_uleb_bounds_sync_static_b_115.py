import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import sync115 as m_sync  # noqa: E402
import sync_without_flush115 as m_swf  # noqa: E402
import sibling_hasher_panic_static as m_sib  # noqa: E402
import x4_drain_reachability_static as m_x4  # noqa: E402


class TestUlebBoundsRocksdbStaticB115(unittest.TestCase):
    def test_valid_max_u64_and_rejects_truncated_or_overflow(self):
        max_u64 = b"\xff" * 9 + b"\x01"
        overflow_10b = b"\xff" * 9 + b"\x02"
        overflow_11b = b"\x80" * 10 + b"\x01"
        truncated = b"\x80\x80"
        for fn in (m_sync._uleb, m_swf._uleb, m_sib._uleb, m_x4._uleb):
            self.assertEqual(fn(b"\x80\x01", 0), (128, 2))
            self.assertEqual(fn(max_u64, 0), ((1 << 64) - 1, 10))
            for bad, off in ((b"", 0), (truncated, 0), (b"\x00", -1), (overflow_10b, 0), (overflow_11b, 0)):
                with self.assertRaises(ValueError, msg=f"{fn.__module__} bad={bad!r} off={off}"):
                    fn(bad, off)


if __name__ == "__main__":
    unittest.main()
