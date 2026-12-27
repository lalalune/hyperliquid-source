"""Regression: test_p06_epochstate_pop_first_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_p06_epochstate_pop_first_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'build.sh', 'probe/src/l1_map.rs', 'probe/src/main.rs', 'bodies.bin', 'offline.log', 'packet.json', 'README.md', 'records.json', 'tools/packet.py', 'tools/relmatch.py', 'tools/relnode.py', 'tools/relobj.py', 'tools/xrefs.py'}", src)

if __name__ == "__main__":
    unittest.main()
