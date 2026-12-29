"""Regression: test_fees_spot_volume_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_fees_spot_volume_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'build.sh', 'compiled.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/l1/src/ledger.rs', 'harness/l1/src/main.rs', 'harness/l1/src/outcomes.rs', 'harness/l1/src/qtys/impl_ntl.rs', 'harness/l1/src/qtys/impl_wei.rs', 'harness/l1/src/qtys/mod.rs', 'harness/l1/src/spot.rs', 'harness/l1/src/spot_meta.rs', 'harness/outside/Cargo.toml', 'harness/outside/src/lib.rs', 'offline.log', 'plan.json', 'records.json']", src)
        self.assertIn("['README.md', 'comparison.json', 'offline.log', 'packet.json', 'placed.bin', 'previous.json', 'rebuild.py', 'windows.json', 'witnesses.json']", src)
if __name__ == "__main__":
    unittest.main()
