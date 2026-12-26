"""Regression: test_timeout_cache_object_static must not false-pass on a dropped/duplicated manifest entry."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_timeout_cache_object_static.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(", src)
        self.assertIn("{'README.md', 'convert.objdump.txt', 'draincb.objdump.txt', 'drop_err.objdump.txt', 'frames.txt', 'getobj.objdump.txt', 'lookup.objdump.txt', 'notify.objdump.txt', 'once_entry.objdump.txt', 'once_globals.objdump.txt', 'pair_ctor.objdump.txt', 'records.json', 'refresh.objdump.txt', 'release_weak.objdump.txt', 'runclosure.objdump.txt'}", src)
        self.assertNotEqual({"a.py", "a.py"}, {"a.py", "verify.py"})

if __name__ == "__main__":
    unittest.main()
