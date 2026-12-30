"""Regression: research/work-items/RE-001-stats-snapshot-insert-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-stats-snapshot-insert-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'bound_getter.txt', 'caller.txt', 'callers.tsv', 'census.py', 'comparator.txt', 'count_getter.txt', 'dtor_a.txt', 'dtor_b.txt', 'export_excerpts.py', 'frames.txt', 'hex_helper.txt', 'initializer.txt', 'key_parse.txt', 'locked_lookup.txt', 'lower_bound.txt', 'main.txt', 'map_copy.txt', 'node_init.txt', 'parse_u64.txt', 'records.json', 'relocations.txt', 'slot1_a.txt', 'slot1_b.txt', 'slot2_a.txt', 'slot2_b.txt', 'slot3_a.txt', 'slot4_a.txt', 'slot5.txt', 'slot6_a.txt', 'slot6_b.txt', 'slot7_a.txt', 'slot7_b.txt', 'state_init.txt', 'status_builder.txt', 'strdup.txt', 'string_ctor.txt', 'tree_free_a.txt', 'tree_free_b.txt', 'verify.py', 'wrapper.txt']", src)
if __name__ == "__main__":
    unittest.main()
