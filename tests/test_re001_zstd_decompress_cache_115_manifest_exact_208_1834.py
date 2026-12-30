"""Regression: research/work-items/RE-001-zstd-decompress-cache-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-zstd-decompress-cache-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'callers.tsv', 'census.py', 'claim-61c1e10.objdump.txt', 'claim-landing-61c1dec.objdump.txt', 'create-dctx-628c0b0.objdump.txt', 'export_excerpts.py', 'factory-61c1ce0.objdump.txt', 'frames.txt', 'gen_records.py', 'getter-61c2120.objdump.txt', 'picker-60d5cd0.objdump.txt', 'records.json', 'relocations.txt', 'seed-61c4080.objdump.txt', 'static-init-61c20d0.objdump.txt', 'table-ctor-61c1f30.objdump.txt', 'teardown-61c1d60.objdump.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
