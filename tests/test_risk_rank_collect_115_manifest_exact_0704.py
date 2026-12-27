"""Regression: test_risk_rank_collect_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_risk_rank_collect_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'research/work-items/RE-007-node115-risk-rank-collect/README.md', 'research/work-items/RE-007-node115-risk-rank-collect/bodies.bin', 'research/work-items/RE-007-node115-risk-rank-collect/callers.py', 'research/work-items/RE-007-node115-risk-rank-collect/offline.log', 'research/work-items/RE-007-node115-risk-rank-collect/packet.json', 'research/work-items/RE-007-node115-risk-rank-collect/records.json', 'research/work-items/RE-007-node115-risk-rank-collect/register.py', 'research/work-items/RE-007-node115-risk-rank-collect/verify.py', 'src/node115-risk-rank-collect/Cargo.lock', 'src/node115-risk-rank-collect/Cargo.toml', 'src/node115-risk-rank-collect/main.rs', 'src/node115-risk-rank-collect/README.md', 'src/node115-risk-rank-collect/rows/Cargo.toml', 'src/node115-risk-rank-collect/rows/lib.rs', 'tests/test_risk_rank_collect_115.py'}", src)

if __name__ == "__main__":
    unittest.main()
