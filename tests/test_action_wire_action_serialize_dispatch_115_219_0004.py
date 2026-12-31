"""Regression: test_action_wire_action_serialize_dispatch_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_action_wire_action_serialize_dispatch_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'action_serialize.rs', 'arms.tsv', 'build.sh', 'cgu_sweep.sh', 'cgu_sweep.tsv', 'crosscheck.log', 'crosscheck.py', 'crosscheck.tsv', 'entry_context.rs', 'gen_source.py', 'offline.log', 'rebuilt.bin', 'records.json', 'vectors.tsv', 'verify.py', 'windows.json']", src)
if __name__ == "__main__":
    unittest.main()
