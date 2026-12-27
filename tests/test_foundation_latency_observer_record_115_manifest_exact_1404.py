"""Regression: test_foundation_latency_observer_record_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_foundation_latency_observer_record_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'build.sh', 'callers.py', 'extract.py', 'offline.log', 'ours.bin', 'probe-delta/base/src/histogram.rs', 'probe-delta/base/src/lib.rs', 'probe-delta/base/src/metrics.rs', 'probe-delta/base/src/records.rs', 'probe-delta/hl/src/main.rs', 'records.json', 'sweep.sh', 'variants/v4_baseline.rs', 'variants/v5_drop_samples_early.rs', 'variants/v6_nonneg_sums.rs', 'variants/v7_saturating_get.rs', 'variants/v8_saturating_scaled.rs']", src)
if __name__ == "__main__":
    unittest.main()
