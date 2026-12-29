"""Spec.run must refuse a kind outside TARGETS instead of silently
treating it as the MONTH scanner."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import chrono_rfc2822_parse_115 as tool  # noqa: E402


class UnknownKindTests(unittest.TestCase):
    def test_unknown_kinds_are_refused(self):
        for kind in (999, -1, 0, tool.ZONE, tool.TRIM):
            with self.assertRaises(ValueError, msg=kind):
                tool.Spec().run(tool.Case(kind, b"Jan"))

    def test_month_kind_still_runs(self):
        got = tool.Spec().run(tool.Case(tool.MONTH, b"Jan"))
        self.assertEqual(got[0], "out")


if __name__ == "__main__":
    unittest.main()
