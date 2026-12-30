"""Regression: test_node115_container_drops must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_container_drops.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'build.sh', 'offline.log', 'packet.json', 'probe/pair/Cargo.lock', 'probe/pair/Cargo.toml', 'probe/pair/src/main.rs', 'probe/queue/Cargo.lock', 'probe/queue/Cargo.toml', 'probe/queue/src/main.rs', 'probe/rows/Cargo.lock', 'probe/rows/Cargo.toml', 'probe/rows/src/main.rs', 'probe/shared/Cargo.lock', 'probe/shared/Cargo.toml', 'probe/shared/src/main.rs', 'probe/writers/Cargo.lock', 'probe/writers/Cargo.toml', 'probe/writers/src/main.rs', 'records.json', 'tools/packet.py', 'tools/relmatch.py', 'tools/relnode.py', 'tools/relobj.py']", src)
if __name__ == "__main__":
    unittest.main()
