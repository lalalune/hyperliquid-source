"""Regression: research/work-items/RE-001-cfoptions-maps-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-cfoptions-maps-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'atexit.tsv', 'blocks.tsv', 'census.py', 'consumer-fifo-parser-607e560.objdump.txt', 'consumer-nested-bottommost-60833b0.objdump.txt', 'consumer-nested-compression-6083490.objdump.txt', 'consumer-options-dump-6086e00.objdump.txt', 'consumer-section-header-60c4550.objdump.txt', 'consumer-section-matcher-607dd50.objdump.txt', 'entries.tsv', 'export_excerpts.py', 'fn-6099ce0.objdump.txt', 'fn-60ba0b0.objdump.txt', 'fn-60bedc0.objdump.txt', 'fn-60c1d50.objdump.txt', 'frames.txt', 'gen_records.py', 'helper-enum18-6083c90.objdump.txt', 'helper-factory-607ea10.objdump.txt', 'helper-nested-wrap-607f1b0.objdump.txt', 'helper-pair-move-60842a0.objdump.txt', 'helper-type19-5e32c70.objdump.txt', 'helper-type22-6083a90.objdump.txt', 'helper-vector-6083570.objdump.txt', 'helper-vector-6083d80.objdump.txt', 'helpers.tsv', 'map-dtor-5d3f820.objdump.txt', 'movefn-5e32b10.objdump.txt', 'movefn-5e332c0.objdump.txt', 'pair-ctor-5d400f0.objdump.txt', 'range-ctor-5d405b0.objdump.txt', 'ranges.tsv', 'record-dtor-5d3f950.objdump.txt', 'records.json', 'relocations.txt', 'sections.tsv', 'specials.tsv', 'static-initializer-6089b50.objdump.txt', 'thunk-6093030.objdump.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
