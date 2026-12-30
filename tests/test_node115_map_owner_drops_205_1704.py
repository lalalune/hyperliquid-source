"""Regression: test_node115_map_owner_drops must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_map_owner_drops.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'build.sh', 'offline.log', 'packet.json', 'probe/house/Cargo.lock', 'probe/house/Cargo.toml', 'probe/house/src/main.rs', 'probe/values/Cargo.lock', 'probe/values/Cargo.toml', 'probe/values/src/main.rs', 'records.json', 'tools/packet.py', 'tools/relmatch.py', 'tools/relnode.py', 'tools/relobj.py']", src)
if __name__ == "__main__":
    unittest.main()
