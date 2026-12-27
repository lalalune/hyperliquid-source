"""Regression: duplicate/degenerate unwind sites and empty decode must be refused."""
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i3927-bind-poll-consumers"
spec = importlib.util.spec_from_file_location("bind_poll_1834", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

CODE = [SimpleNamespace(address=0, size=10), SimpleNamespace(address=10, size=10)]


class SitesExact(unittest.TestCase):
    def test_duplicate_site_refused(self):
        with self.assertRaisesRegex(ValueError, "degenerate sites"):
            v.sites(CODE, [[0, 10, 0, 0], [0, 10, 0, 0]])

    def test_zero_length_site_refused(self):
        with self.assertRaisesRegex(ValueError, "degenerate sites"):
            v.sites(CODE, [[0, 0, 0, 0]])

    def test_empty_decode_refused(self):
        with self.assertRaisesRegex(ValueError, "incomplete decode"):
            v.decode(b"")


if __name__ == "__main__":
    unittest.main()
