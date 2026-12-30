"""Regression: research/work-items/RE-001-enum-registries-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-enum-registries-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'builder-map-60bd6e0.objdump.txt', 'builder-map-60bd980.objdump.txt', 'builder-map-60bdc20.objdump.txt', 'builder-map-60bdec0.objdump.txt', 'builder-unordered-60c4950.objdump.txt', 'builder-unordered-60c4ea0.objdump.txt', 'builder-unordered-60c53f0.objdump.txt', 'builder-unordered-60c5940.objdump.txt', 'builder-unordered-60c5e90.objdump.txt', 'builder-unordered-60c6470.objdump.txt', 'builder-unordered-60c69c0.objdump.txt', 'builder-unordered-60c6f10.objdump.txt', 'census.py', 'consumer-checksum-serialize-60d8b10.objdump.txt', 'consumer-compression-filter-5d85480.objdump.txt', 'consumer-serialize-60b50c0.objdump.txt', 'export_excerpts.py', 'fn-60ba600.objdump.txt', 'fn-60bedc0.objdump.txt', 'gen_records.py', 'init-thunk-60c8710.objdump.txt', 'parse-60be160.objdump.txt', 'parse-60be2b0.objdump.txt', 'parse-60be400.objdump.txt', 'parse-60be550.objdump.txt', 'parse-60be6a0.objdump.txt', 'parse-60be7f0.objdump.txt', 'parse-60be940.objdump.txt', 'records.json', 'registries.tsv', 'static-initializer-60c78a0.objdump.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
