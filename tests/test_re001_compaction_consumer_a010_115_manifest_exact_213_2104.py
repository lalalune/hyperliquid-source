"""Regression: research/work-items/RE-001-compaction-consumer-a010-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-compaction-consumer-a010-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'callers.tsv', 'census.py', 'derive_names.py', 'export_excerpts.py', 'filler.txt', 'final.txt', 'fmt_pct.txt', 'frames.txt', 'initializer.txt', 'inner_insert.txt', 'key_a.txt', 'key_b.txt', 'key_c.txt', 'key_d.txt', 'main.txt', 'map_find_insert.txt', 'map_node_create.txt', 'move_assign.txt', 'name_gate1.txt', 'name_gate2.txt', 'name_getter.txt', 'name_join.txt', 'name_lookup1.txt', 'name_lookup2.txt', 'node_create.txt', 'outer_insert.txt', 'records.json', 'relocations.txt', 'scalar_sum.txt', 'scalar_sum2.txt', 'string_move_assign.txt', 'tag_index.txt', 'tree_erase.txt', 'tree_free.txt', 'u64str.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
