"""Regression: test_outcome_deployer_limits_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_outcome_deployer_limits_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['research/work-items/RE-007-i3920-outcome-deployer-limits/README.md', 'research/work-items/RE-007-i3920-outcome-deployer-limits/bodies.bin', 'research/work-items/RE-007-i3920-outcome-deployer-limits/build.py', 'research/work-items/RE-007-i3920-outcome-deployer-limits/census.json', 'research/work-items/RE-007-i3920-outcome-deployer-limits/harness/Cargo.lock', 'research/work-items/RE-007-i3920-outcome-deployer-limits/harness/Cargo.toml', 'research/work-items/RE-007-i3920-outcome-deployer-limits/harness/b/Cargo.toml', 'research/work-items/RE-007-i3920-outcome-deployer-limits/harness/b/src/main.rs', 'research/work-items/RE-007-i3920-outcome-deployer-limits/harness/rust-toolchain.toml', 'research/work-items/RE-007-i3920-outcome-deployer-limits/harness/st/Cargo.toml', 'research/work-items/RE-007-i3920-outcome-deployer-limits/harness/st/src/lib.rs', 'research/work-items/RE-007-i3920-outcome-deployer-limits/offline.log', 'research/work-items/RE-007-i3920-outcome-deployer-limits/plan.json', 'tests/test_outcome_deployer_limits_115.py']", src)
if __name__ == "__main__":
    unittest.main()
