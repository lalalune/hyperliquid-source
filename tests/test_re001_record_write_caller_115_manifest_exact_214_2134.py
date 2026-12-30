"""Regression: research/work-items/RE-001-record-write-caller-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-record-write-caller-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'callers.tsv', 'census.py', 'export_excerpts.py', 'fallback.txt', 'fallback_final.txt', 'fallback_get.txt', 'fallback_get_alias.txt', 'fallback_grow.txt', 'fallback_set.txt', 'frames.txt', 'hash_combine.txt', 'hashmap.txt', 'hashmap_rehash.txt', 'main.txt', 'map_lookup.txt', 'post_hook.txt', 'produce_ctor.txt', 'record_insert.txt', 'record_write.txt', 'records.json', 'register.txt', 'relocations.txt', 'sibling_write.txt', 'status_builder.txt', 'status_move.txt', 'strdup.txt', 'stub.txt', 'validator.txt', 'varint-replay.log', 'varint_encode.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
