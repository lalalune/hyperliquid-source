"""Regression: test_node115_lu_entryprobe must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_node115_lu_entryprobe.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'EVIDENCE.md', 'records.json', 'pb_probe.hex', 'pb_probe.objdump.txt', '../../../tools/node115_lu_entryprobe.py', '../../../tests/test_node115_lu_entryprobe.py', '../../../tests/test_node115_lu_entryprobe_identity.py'}", src)

if __name__ == "__main__":
    unittest.main()
