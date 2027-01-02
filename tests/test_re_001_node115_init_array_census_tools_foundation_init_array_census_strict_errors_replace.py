"""Tests for strict-errors-replace in research/work-items/RE-001-node115-init-array-census/tools/foundation_init_array_census.py.

1 decode site(s) used errors="replace"/"ignore", which silently
mangles invalid bytes (U+FFFD substitution or dropped bytes) instead of
surfacing a corrupt/wrong-offset read. The fix decodes strictly. Source
is checked by text so module-level setup is not run.
"""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'research/work-items/RE-001-node115-init-array-census/tools/foundation_init_array_census.py'
SITES = 1

class StrictDecodeTest(unittest.TestCase):
    def test_no_lossy_decode_remains(self):
        src = TOOL.read_text(encoding="utf-8")
        hits = re.findall(r"\.decode\([^)]{0,80}?(?:replace|ignore)", src, re.S)
        self.assertEqual(hits, [])

    def test_valid_bytes_decode_positive_control(self):
        self.assertEqual(b"abc_123".decode("ascii"), "abc_123")
        self.assertEqual("caf\u00e9".encode("utf-8").decode("utf-8"), "caf\u00e9")

    def test_invalid_bytes_raise_instead_of_mangling(self):
        with self.assertRaises(UnicodeDecodeError):
            b"\xff\xfe".decode("ascii")
        with self.assertRaises(UnicodeDecodeError):
            b"\xff".decode("utf-8")

if __name__ == "__main__":
    unittest.main()
