"""Regression: test_risk_book_lookups_115.py must not false-pass on weakened manifest evidence.

The manifest test used to require only >=8 rows and hash-check listed entries,
so dropping README.md together with its entry (20 rows -> 19) or duplicating
an entry still passed. It now requires the exact sorted manifest entry list.
"""
import ast
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name("test_risk_book_lookups_115.py")

EXPECTED_MANIFEST_ENTRIES = [
    "research/work-items/RE-007-node115-risk-book-lookups/README.md",
    "research/work-items/RE-007-node115-risk-book-lookups/bodies.bin",
    "research/work-items/RE-007-node115-risk-book-lookups/callers.py",
    "research/work-items/RE-007-node115-risk-book-lookups/cfi.sh",
    "research/work-items/RE-007-node115-risk-book-lookups/cfi_compare.py",
    "research/work-items/RE-007-node115-risk-book-lookups/compare.py",
    "research/work-items/RE-007-node115-risk-book-lookups/diff.sh",
    "research/work-items/RE-007-node115-risk-book-lookups/offline.log",
    "research/work-items/RE-007-node115-risk-book-lookups/packet.json",
    "research/work-items/RE-007-node115-risk-book-lookups/records.json",
    "research/work-items/RE-007-node115-risk-book-lookups/register.py",
    "research/work-items/RE-007-node115-risk-book-lookups/scan.sh",
    "research/work-items/RE-007-node115-risk-book-lookups/variants.py",
    "research/work-items/RE-007-node115-risk-book-lookups/verify.py",
    "src/node115-risk-book-lookups/Cargo.lock",
    "src/node115-risk-book-lookups/Cargo.toml",
    "src/node115-risk-book-lookups/README.md",
    "src/node115-risk-book-lookups/src/main.rs",
    "src/node115-risk-book-lookups/tests/target_vectors.rs",
    "tests/test_risk_book_lookups_115.py",
]


class ExactEvidenceTests(unittest.TestCase):
    def test_exact_manifest_list_required(self):
        tree = ast.parse(TARGET.read_text(encoding="utf-8"))
        found = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                if node.targets[0].id == "EXPECTED_MANIFEST_ENTRIES":
                    found["entries"] = ast.literal_eval(node.value)
        self.assertIn("entries", found, "EXPECTED_MANIFEST_ENTRIES not defined in test_risk_book_lookups_115.py")
        self.assertEqual(sorted(found["entries"]), sorted(EXPECTED_MANIFEST_ENTRIES))
        self.assertEqual(len(found["entries"]), len(set(found["entries"])))
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("EXPECTED_MANIFEST_ENTRIES", src.split("def test_manifest_matches_files", 1)[1])


if __name__ == "__main__":
    unittest.main()
