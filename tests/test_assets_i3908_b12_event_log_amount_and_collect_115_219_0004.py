"""Regression: test_assets_i3908_b12_event_log_amount_and_collect_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_assets_i3908_b12_event_log_amount_and_collect_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/l1/Cargo.toml', 'harness/l1/src/err.rs', 'harness/l1/src/events.rs', 'harness/l1/src/events/clock.rs', 'harness/l1/src/events/record.rs', 'harness/l1/src/fast.rs', 'harness/l1/src/ledger.rs', 'harness/l1/src/lib.rs', 'harness/l1/src/parse.rs', 'harness/l1/src/smallmap.rs', 'harness/l1/src/spend.rs', 'harness/l1/src/spot_meta.rs', 'offline.log', 'windows.json']", src)
if __name__ == "__main__":
    unittest.main()
