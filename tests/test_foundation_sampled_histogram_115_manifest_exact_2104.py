"""Regression: test_foundation_sampled_histogram_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_foundation_sampled_histogram_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['./README.md', './base/Cargo.toml', './base/src/histogram.rs', './base/src/lib.rs', './base/src/sampled.rs', './base/src/sampler.rs', './bodies.bin', './callers.py', './harness/Cargo.lock', './harness/Cargo.toml', './harness/src/main.rs', './offline.log', './packet.json', './rebuild.py', './records.json', './sweep.py', './variants/few-first-or.rs', './variants/if-else-stride.rs', './variants/max-stride.rs', './variants/negated-and.rs', './variants/short-circuit-or.rs', './variants/store-in-both-arms.rs']", src)
if __name__ == "__main__":
    unittest.main()
