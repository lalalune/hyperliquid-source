"""Regression: test_foundation_i3906_dec25_log_state_cguard_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_foundation_i3906_dec25_log_state_cguard_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['research/byte-windows/fp-foundation-3906-dec25-log-state-payload.json', 'research/work-items/RE-001-i3906-dec25-log-state-cguard/README.md', 'research/work-items/RE-001-i3906-dec25-log-state-cguard/bodies.bin', 'research/work-items/RE-001-i3906-dec25-log-state-cguard/harness/crit.rs', 'research/work-items/RE-001-i3906-dec25-log-state-cguard/harness/jem_shim.rs', 'research/work-items/RE-001-i3906-dec25-log-state-cguard/harness/main.rs', 'research/work-items/RE-001-i3906-dec25-log-state-cguard/records.json', 'research/work-items/RE-001-i3906-dec25-log-state-cguard/verify.py', 'src/node115-base/src/guards.rs', 'src/node115-base/tests/c_guard.rs', 'src/node115-base/tests/integration.rs', 'tests/test_foundation_i3906_dec25_log_state_cguard_115.py']", src)
if __name__ == "__main__":
    unittest.main()
