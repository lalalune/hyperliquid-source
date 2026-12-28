"""Regression: test_reth115_tx_signed_json_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_reth115_tx_signed_json_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'build.sh', 'census.json', 'census.py', 'jem/Cargo.toml', 'nearmiss.sh', 'offline.log', 'rethp/Cargo.toml', 'rethp/src/lib.rs', 'src/both.rs', 'src/cases.rs', 'src/decode.rs', 'src/encode.rs', 'src/lib.rs', 'src/main.rs', 'src/reth115.rs', 'src/tail.rs']", src)
if __name__ == "__main__":
    unittest.main()
