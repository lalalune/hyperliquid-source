"""Regression: research/work-items/RE-001-optiontypeinfo-maps-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-optiontypeinfo-maps-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'atexit.tsv', 'blocks.tsv', 'census.py', 'census_consumers.py', 'consumer-bothmaps-60a47f0.objdump.txt', 'consumer-mutable-60a1d60.objdump.txt', 'consumer-mutable-60a2080.objdump.txt', 'consumers.tsv', 'dtor-609fff0.objdump.txt', 'dtor-map-60a00a0.objdump.txt', 'dtor-strings-609fd10.objdump.txt', 'enum-dtor-609fe90.objdump.txt', 'enum-dtor-609ff40.objdump.txt', 'enum_maps.tsv', 'export_excerpts.py', 'fn-6099ce0.objdump.txt', 'fn-60ba0b0.objdump.txt', 'fn-60ba600.objdump.txt', 'fn-60bb890.objdump.txt', 'fn-60bedc0.objdump.txt', 'fn-60bfda0.objdump.txt', 'fn-60c0e90.objdump.txt', 'fn-60c18b0.objdump.txt', 'fn-60c78a0.objdump.txt', 'frames.txt', 'gen_records.py', 'helper-enummap1-60a76c0.objdump.txt', 'helper-enummap2-60a7c90.objdump.txt', 'helper-enummap3-60a8260.objdump.txt', 'helper-enummap4-60a8830.objdump.txt', 'helper-mid1-60a64d0.objdump.txt', 'helper-mid2-60a65c0.objdump.txt', 'helper-mid3-60a66b0.objdump.txt', 'helper-mid4-60a67a0.objdump.txt', 'helper-nested-60a0180.objdump.txt', 'helper-nested-60a63d0.objdump.txt', 'helper-nested-60a6450.objdump.txt', 'helper-nested-strfn-609f1c0.objdump.txt', 'helper-nested-strfn-609f1f0.objdump.txt', 'helper-nested-strfn-609f220.objdump.txt', 'map-dtor-5d3f820.objdump.txt', 'midhelpers.tsv', 'movefn-5e32b10.objdump.txt', 'movefn-5e332c0.objdump.txt', 'pair-ctor-5d400f0.objdump.txt', 'range-ctor-5d405b0.objdump.txt', 'ranges.tsv', 'record-dtor-5d3f950.objdump.txt', 'records.json', 'relocations.txt', 'special_pairs.py', 'special_pairs.tsv', 'static-initializer-60aa2b0.objdump.txt', 'string-ctor-609fb90.objdump.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
