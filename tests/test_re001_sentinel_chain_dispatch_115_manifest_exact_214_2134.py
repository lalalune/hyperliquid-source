"""Regression: research/work-items/RE-001-sentinel-chain-dispatch-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-sentinel-chain-dispatch-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'census.py', 'export_excerpts.py', 'frames.txt', 'inputs/original-manifest.txt', 'inputs/sentinel_chain_dispatch_115.py', 'inputs/sentinel_chain_dispatch_115_test.py', 'integration.log', 'records.json', 'relocations.txt', 'sentinel70_0x5d2efc0.objdump', 'sentinel78_0x5d2ef10.objdump', 'sentinel98_0x5d2f070.objdump', 'tests/test_sentinel_chain_dispatch_115.py', 'tools/sentinel_chain_dispatch_115.py', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
