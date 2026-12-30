"""Regression: test_assets_i3908_json_struct_readers_wave2b_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_assets_i3908_json_struct_readers_wave2b_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'offline.log', 'records.json', 'src/capture.rs', 'src/first.rs', 'src/main.rs', 'src/second.rs', 'src/stand_ins.rs', 'src/w2b.rs', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
