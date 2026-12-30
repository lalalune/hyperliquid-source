"""Regression: research/work-items/RE-001-snapshot-consumer-8360-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-snapshot-consumer-8360-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'caller_5ef9520.txt', 'callers.tsv', 'census.py', 'cleanup.txt', 'elapsed.txt', 'export_excerpts.py', 'fmt_pct.txt', 'frames.txt', 'initializer.txt', 'initializer_cleanup.txt', 'key_bytes.txt', 'key_capacity.txt', 'key_count.txt', 'key_di.txt', 'key_percent.txt', 'key_secs_for_last.txt', 'key_secs_since_last.txt', 'main.txt', 'map_find_insert.txt', 'map_insert.txt', 'map_insert_pos.txt', 'map_node_create.txt', 'records.json', 'relocations.txt', 'role_name.txt', 'site-5ef96db.txt', 'string_compare.txt', 'string_fini.txt', 'string_init.txt', 'string_move_assign.txt', 'to_string.txt', 'tree_destroy.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
