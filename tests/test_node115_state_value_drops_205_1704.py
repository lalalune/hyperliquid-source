"""Regression: test_node115_state_value_drops must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_state_value_drops.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'build.sh', 'offline.log', 'packet.json', 'probe/book/Cargo.lock', 'probe/book/Cargo.toml', 'probe/book/src/main.rs', 'probe/boxed/Cargo.lock', 'probe/boxed/Cargo.toml', 'probe/boxed/src/main.rs', 'probe/dedup/Cargo.lock', 'probe/dedup/Cargo.toml', 'probe/dedup/src/main.rs', 'probe/info/Cargo.lock', 'probe/info/Cargo.toml', 'probe/info/src/main.rs', 'probe/orders/Cargo.lock', 'probe/orders/Cargo.toml', 'probe/orders/src/main.rs', 'probe/states/Cargo.lock', 'probe/states/Cargo.toml', 'probe/states/src/main.rs', 'records.json', 'tools/packet.py', 'tools/relmatch.py', 'tools/relnode.py', 'tools/relobj.py']", src)
if __name__ == "__main__":
    unittest.main()
