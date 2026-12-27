"""Regression: test_staking_i3928_reward_lifecycle_attempt_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_staking_i3928_reward_lifecycle_attempt_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'base/l1_map/entry.rs', 'base/l1_map/mod.rs', 'base/lib.rs', 'env.rs', 'lifecycle.rs', 'lifecycle_bodies.rs', 'offline.log', 'records.json', 'reward.rs', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
