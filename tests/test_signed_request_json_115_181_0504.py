"""Regression: test_signed_request_json_115 must not false-pass on weakened manifest evidence."""
import ast
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name("test_signed_request_json_115.py")
EXPECTED = ['README.md', 'controls.json', 'fdes.tsv', 'vectors.tsv', 'verify.py']


class ExactEvidenceTests(unittest.TestCase):
    def test_expected_entries_exact(self):
        tree = ast.parse(TARGET.read_text(encoding="utf-8"))
        found = None
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") == "EXPECTED_MANIFEST_ENTRIES":
                found = ast.literal_eval(node.value)
        self.assertIsNotNone(found, "EXPECTED_MANIFEST_ENTRIES missing")
        self.assertEqual(sorted(found), EXPECTED)
        self.assertEqual(len(found), len(set(found)), "duplicates in EXPECTED_MANIFEST_ENTRIES")

    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("sorted(EXPECTED_MANIFEST_ENTRIES)", src)
        self.assertIn('"manifest entries mismatch"', src)


if __name__ == "__main__":
    unittest.main()
