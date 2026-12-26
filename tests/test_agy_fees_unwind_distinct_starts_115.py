"""Regression: fees unwind sweep must cover 44 distinct starts."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11364-unwind-sweep-agy-fees-closure"
spec = importlib.util.spec_from_file_location("fees_unwind_verify", PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


class FeesUnwindDistinctStartsTests(unittest.TestCase):
    def test_distinct_passes_duplicate_rejected(self):
        rows = [{"start": hex(0x1000 + i * 16)} for i in range(44)]
        verify.check_distinct_starts(rows)
        rows[-1] = dict(rows[0])  # 44 rows, 43 distinct starts
        with self.assertRaises(ValueError):
            verify.check_distinct_starts(rows)


if __name__ == "__main__":
    unittest.main()
