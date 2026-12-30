"""Regression: research/work-items/RE-001-snapshot-consumer-97b0-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-snapshot-consumer-97b0-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'callers.tsv', 'census.py', 'cleanup.txt', 'derive_names.py', 'export_excerpts.py', 'fmt_pct.txt', 'frames.txt', 'initializer.txt', 'main.txt', 'map_find_insert.txt', 'map_insert.txt', 'map_node_create.txt', 'name_join.txt', 'name_lookup1.txt', 'name_lookup2.txt', 'pair_range_insert.txt', 'range_insert.txt', 'records.json', 'relocations.txt', 'string_assign.txt', 'string_compare.txt', 'string_move_assign.txt', 'thunk.txt', 'thunk_cleanup.txt', 'verify.py', 'walker.txt']", src)
if __name__ == "__main__":
    unittest.main()
