"""Regression: test_agy_l1shared_batch1_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_agy_l1shared_batch1_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'offline.log', 'probe_collect/Cargo.lock', 'probe_collect/Cargo.toml', 'probe_collect/base/Cargo.toml', 'probe_collect/base/src/lib.rs', 'probe_collect/src/main.rs', 'probe_cseq/Cargo.lock', 'probe_cseq/Cargo.toml', 'probe_cseq/src/main.rs', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
