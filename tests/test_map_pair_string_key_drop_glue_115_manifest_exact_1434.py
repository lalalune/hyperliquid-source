"""Regression: test_map_pair_string_key_drop_glue_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_map_pair_string_key_drop_glue_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/gen.py', 'harness/specs/pairs.py', 'harness/specs/string_maps.py', 'match.py', 'objfile.py', 'offline.log', 'windows.json']", src)
if __name__ == "__main__":
    unittest.main()
