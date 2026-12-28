"""Regression: test_i3929_rmp_l1map_action_seq_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_i3929_rmp_l1map_action_seq_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'harness/vg/Cargo.toml', 'harness/vg/src/lib.rs', 'iterator.rs', 'offline.log', 'records.json', 'scalar_kind.rs', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
