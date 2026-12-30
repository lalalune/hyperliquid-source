"""Regression: research/work-items/RE-001-zstd-compress-cache-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-zstd-compress-cache-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'apply-6211a10.objdump.txt', 'bounds-62117e0.objdump.txt', 'callers.tsv', 'census.py', 'create-cctx-6218920.objdump.txt', 'export_excerpts.py', 'factory-61c1c10.objdump.txt', 'factory-landing-61c1bee.objdump.txt', 'frames.txt', 'free-cdict-62187a0.objdump.txt', 'gen_records.py', 'range-check-62119e0.objdump.txt', 'records.json', 'refresh-5f041d0.objdump.txt', 'relocations.txt', 'reset-62188a0.objdump.txt', 'setparam-6212010.objdump.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
