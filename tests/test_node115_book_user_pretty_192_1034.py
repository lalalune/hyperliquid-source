"""Regression: test_node115_book_user_pretty must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_book_user_pretty.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'build.sh', 'controls.sh', 'offline.log', 'packet.json', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/b/Cargo.toml', 'probe/b/src/main.rs', 'probe/k/Cargo.toml', 'probe/k/src/lib.rs', 'probe/l/Cargo.toml', 'probe/l/src/lib.rs', 'records.json', 'tools/packet.py', 'tools/relmatch.py', 'tools/relnode.py', 'tools/relobj.py']", src)
if __name__ == "__main__":
    unittest.main()
