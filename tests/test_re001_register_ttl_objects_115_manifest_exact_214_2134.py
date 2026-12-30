"""Regression: research/work-items/RE-001-register-ttl-objects-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-register-ttl-objects-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'callers.tsv', 'census.py', 'excerpts/creator-6208290.objdump.txt', 'excerpts/creator-cold-62080a4.objdump.txt', 'excerpts/ctor-cf-6202a10.objdump.txt', 'excerpts/ctor-cf-cold-6202976.objdump.txt', 'excerpts/ctor-cff-6205790.objdump.txt', 'excerpts/ctor-cff-cold-620573e.objdump.txt', 'excerpts/ctor-mo-6205560.objdump.txt', 'excerpts/fe-cf-accessor-61e7d80.objdump.txt', 'excerpts/fe-cf-d0-61e7e00.objdump.txt', 'excerpts/fe-cf-d2-61e7cf0.objdump.txt', 'excerpts/fe-cf-matches-61e7d70.objdump.txt', 'excerpts/fe-cff-accessor-6200b20.objdump.txt', 'excerpts/fe-cff-d0-6201240.objdump.txt', 'excerpts/fe-cff-d2-6200a60.objdump.txt', 'excerpts/fe-cff-matches-6200b10.objdump.txt', 'excerpts/fe-mo-accessor-61f0780.objdump.txt', 'excerpts/fe-mo-d0-61f0990.objdump.txt', 'excerpts/fe-mo-d2-61f06f0.objdump.txt', 'excerpts/fe-mo-matches-61f0770.objdump.txt', 'excerpts/invoke-cf-6202ca0.objdump.txt', 'excerpts/invoke-cf-cold-6202c60.objdump.txt', 'excerpts/invoke-cff-6205c60.objdump.txt', 'excerpts/invoke-mo-62056b0.objdump.txt', 'excerpts/invoke-mo-cold-620566b.objdump.txt', 'excerpts/mgr-cf-6200a00.objdump.txt', 'excerpts/mgr-cff-62009d0.objdump.txt', 'excerpts/mgr-mo-62009a0.objdump.txt', 'excerpts/once-6202da0.objdump.txt', 'excerpts/reginvoke-6200a30.objdump.txt', 'excerpts/register-62069f0.objdump.txt', 'excerpts/regmgr-6201000.objdump.txt', 'excerpts/string-assign-62010f0.objdump.txt', 'excerpts/string-build-6201040.objdump.txt', 'excerpts/trigger-6205d20.objdump.txt', 'export_excerpts.py', 'frames.txt', 'gen_records.py', 'records.json', 'relocations.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
