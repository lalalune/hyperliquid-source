"""Regression: test_foundation_i3906_dec25_production_watched_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_foundation_i3906_dec25_production_watched_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'research/work-items/RE-001-i3906-dec25-production-watched/README.md', 'research/work-items/RE-001-i3906-dec25-production-watched/rebuild.py', 'research/work-items/RE-001-i3906-dec25-production-watched/records.json', 'research/work-items/RE-001-i3906-dec25-production-watched/bodies.bin', 'research/work-items/RE-001-i3906-dec25-production-watched/offline.log', 'research/work-items/RE-001-i3906-dec25-production-watched/harness/watch.rs', 'research/work-items/RE-001-i3906-dec25-production-watched/harness/main.rs', 'research/work-items/RE-001-i3906-dec25-production-watched/harness/jem_shim.rs', 'research/byte-windows/fp-foundation-3906-dec25-production-watched.json', 'src/node115-base/src/production.rs', 'src/node115-base/tests/production_watched.rs', 'tests/test_foundation_i3906_dec25_production_watched_115.py'}", src)

if __name__ == "__main__":
    unittest.main()
