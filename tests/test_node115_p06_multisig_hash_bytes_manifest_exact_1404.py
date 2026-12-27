"""Regression: test_node115_p06_multisig_hash_bytes must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_p06_multisig_hash_bytes.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'build.sh', 'offline.log', 'records.json', 'src/lib.rs', 'src/tags.rs', 'tools/candidate.py', 'tools/relnode.py', 'tools/relobj.py', 'tools/xrefs.py']", src)
if __name__ == "__main__":
    unittest.main()
