"""Regression: test_p06_l1map_insert_family_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_p06_l1map_insert_family_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'bodies.bin', 'build.sh', 'Cargo.lock', 'Cargo.toml', 'offline.log', 'packet.json', 'README.md', 'records.json', 'src/l1_map/entry.rs', 'src/l1_map/mod.rs', 'src/lib.rs', 'tools/cmpsym.py', 'tools/packet.py', 'tools/relmatch.py', 'tools/relnode.py', 'tools/relobj.py', 'tools/xrefs.py'}", src)

if __name__ == "__main__":
    unittest.main()
