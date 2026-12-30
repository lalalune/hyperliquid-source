"""Regression: test_db_table_delete_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_db_table_delete_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['Cargo.lock', 'Cargo.toml', 'README.md', 'build.sh', 'controls.py', 'match.json', 'match.py', 'offline.log', 'rebuilt.bin', 'rocks-sys/Cargo.toml', 'rocks-sys/build.rs', 'rocks-sys/src/lib.rs', 'src/main.rs']", src)
if __name__ == "__main__":
    unittest.main()
