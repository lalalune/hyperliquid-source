"""Regression: test_p06_address_map_remove_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_p06_address_map_remove_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'build.sh', 'offline.log', 'packet.json', 'records.json', 'src/l1_map.rs', 'src/lib.rs', 'src/tags.rs', 'tools/cmpsym.py', 'tools/packet.py', 'tools/relmatch.py', 'tools/relnode.py', 'tools/relobj.py', 'tools/xrefs.py']", src)
if __name__ == "__main__":
    unittest.main()
