"""Regression: test_action_wire_l1_src_locations_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_action_wire_l1_src_locations_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'locations.py', 'offline.log', 'probe-src/Cargo.lock', 'probe-src/Cargo.toml', 'probe-src/l1/Cargo.toml', 'probe-src/l1/src/action/mod.rs', 'probe-src/l1/src/action/rmp_signable.rs', 'probe-src/l1/src/action/user_outcome.rs', 'probe-src/l1/src/action/vault_transfer.rs', 'probe-src/l1/src/action/vote_global.rs', 'probe-src/l1/src/action/withdraw3.rs', 'probe-src/l1/src/lib.rs', 'probe.bin', 'records.json', 'target.json']", src)
if __name__ == "__main__":
    unittest.main()
