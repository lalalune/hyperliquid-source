"""Regression: research/work-items/RE-001-compaction-dump-66e0-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-compaction-dump-66e0-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'census.py', 'data_row_formatter.txt', 'export_excerpts.py', 'filler.txt', 'final.txt', 'frames.txt', 'getter_3570.txt', 'header_formatter.txt', 'inner_insert.txt', 'insert_170.txt', 'insert_a0.txt', 'key_total_delays.txt', 'key_total_stops.txt', 'lower_bound_db.txt', 'lower_bound_f20.txt', 'main.txt', 'map_find_insert.txt', 'outer_insert.txt', 'parse_u64.txt', 'priority_name.txt', 'records.json', 'relocations.txt', 'sibling_1d60.txt', 'sibling_6280.txt', 'snapshot_consumer.txt', 'str_assign.txt', 'str_assign_lit.txt', 'str_b20.txt', 'sum_s.txt', 'sum_vec.txt', 'tree_copy.txt', 'tree_free_510.txt', 'tree_free_590.txt', 'tree_free_cc0.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
