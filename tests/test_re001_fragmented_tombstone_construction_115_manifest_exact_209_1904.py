"""Regression: research/work-items/RE-001-fragmented-tombstone-construction-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-fragmented-tombstone-construction-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'block-table-new-60fcee0.objdump.txt', 'callers.tsv', 'census.py', 'ctor-list-5f31470.objdump.txt', 'export_excerpts.py', 'frames.txt', 'gen_records.py', 'map-emplace-5f33670.objdump.txt', 'newiterator-5f29140.objdump.txt', 'once-init-5f2eb90.objdump.txt', 'probe-5f31250.objdump.txt', 'records.json', 'relocations.txt', 'split-by-snapshot-5f33950.objdump.txt', 'truncated-split-5f269e0.objdump.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
