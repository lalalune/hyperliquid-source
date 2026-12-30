"""Regression: research/work-items/RE-001-optiontypeinfo-type2122-arm-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-optiontypeinfo-type2122-arm-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'census.py', 'export_excerpts.py', 'fn-5e33fb0-config-dtor.objdump.txt', 'fn-607d190-parse-manager.objdump.txt', 'fn-607ea10-factory-builder.objdump.txt', 'fn-60809e0-custom-parse.objdump.txt', 'fn-6083a90-type22-helper.objdump.txt', 'fn-60956f0-empty-status.objdump.txt', 'fn-6096f40-scan-options.objdump.txt', 'fn-6097110-configure-slot9.objdump.txt', 'fn-6099e70-set-equals.objdump.txt', 'fn-609b700-apply-created.objdump.txt', 'fn-609b8a0-create-by-name.objdump.txt', 'fn-609ba30-set-no-equals-fwd.objdump.txt', 'fn-609d980-get-option-name.objdump.txt', 'fn-60b9d70-config-copy.objdump.txt', 'fn-60bb9a0-serialize.objdump.txt', 'fn-60bedc0-apply.objdump.txt', 'fn-60c1190-map-parse.objdump.txt', 'frames.txt', 'gen_records.py', 'literals.tsv', 'reachability.tsv', 'records.json', 'type22-entries.tsv', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
