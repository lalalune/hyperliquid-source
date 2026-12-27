"""Regression: test_hip3_deploy_clone_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_hip3_deploy_clone_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'clones.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/action_traits_crate/Cargo.lock', 'harness/action_traits_crate/Cargo.toml', 'harness/action_traits_crate/src/bytes.rs', 'harness/action_traits_crate/src/deploy.rs', 'harness/action_traits_crate/src/hex.rs', 'harness/action_traits_crate/src/lib.rs', 'harness/action_traits_crate/src/outcome.rs', 'harness/action_traits_crate/src/payloads.rs', 'harness/action_traits_crate/src/types.rs', 'harness/action_traits_crate/src/unvalidated.rs', 'harness/action_traits_crate/src/user.rs', 'harness/action_traits_crate/src/validator.rs', 'harness/action_traits_crate/src/vote_global.rs', 'harness/src/main.rs', 'normdiff.py', 'offline.log', 'plan.json']", src)
if __name__ == "__main__":
    unittest.main()
