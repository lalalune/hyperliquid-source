"""Regression: test_exchange_outcome_deploy_limit_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_exchange_outcome_deploy_limit_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['research/work-items/RE-010-node115-exchange-outcome-deploy-limit/README.md', 'research/work-items/RE-010-node115-exchange-outcome-deploy-limit/bodies.bin', 'research/work-items/RE-010-node115-exchange-outcome-deploy-limit/callee_compare.sh', 'research/work-items/RE-010-node115-exchange-outcome-deploy-limit/caller_strings.py', 'research/work-items/RE-010-node115-exchange-outcome-deploy-limit/callers.py', 'research/work-items/RE-010-node115-exchange-outcome-deploy-limit/cfi.sh', 'research/work-items/RE-010-node115-exchange-outcome-deploy-limit/cfi_compare.py', 'research/work-items/RE-010-node115-exchange-outcome-deploy-limit/offline.log', 'research/work-items/RE-010-node115-exchange-outcome-deploy-limit/packet.json', 'research/work-items/RE-010-node115-exchange-outcome-deploy-limit/records.json', 'research/work-items/RE-010-node115-exchange-outcome-deploy-limit/register.py', 'research/work-items/RE-010-node115-exchange-outcome-deploy-limit/verify.py', 'src/node115-exchange-outcome-deploy-limit/Cargo.lock', 'src/node115-exchange-outcome-deploy-limit/Cargo.toml', 'src/node115-exchange-outcome-deploy-limit/src/main.rs', 'tests/test_exchange_outcome_deploy_limit_115.py']", src)
if __name__ == "__main__":
    unittest.main()
