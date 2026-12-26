"""Regression: test_i11390_phantom_ring_clones_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_i11390_phantom_ring_clones_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'bodies.bin', 'build.sh', 'census.json', 'harness/ring208.rs', 'harness/tiers.rs', 'harness/untriggered.rs', 'harness/votes.rs', 'harness/wire.rs', 'offline.log', 'plan.json'}", src)

if __name__ == "__main__":
    unittest.main()
