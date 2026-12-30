"""Regression: research/work-items/RE-001-chain-histogram-snapshot-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-chain-histogram-snapshot-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'arena-ctor-605dd90.objdump.txt', 'bucket_count_init.txt', 'callers.tsv', 'census.py', 'counter-add-605e830.objdump.txt', 'export_excerpts.py', 'frames.txt', 'gen_records.py', 'host-605feb0.objdump.txt', 'index-builder-605f290.objdump.txt', 'index-insert-605f340.objdump.txt', 'locked_init.txt', 'log-gate-5fcef60.objdump.txt', 'record.txt', 'record_thunk.txt', 'records.json', 'relocations.txt', 'size-normalizer-605cfa0.objdump.txt', 'thread-seed-61c4080.objdump.txt', 'tostring_entry.txt', 'verify.py', 'vtables.tsv']", src)
if __name__ == "__main__":
    unittest.main()
