"""Regression: test_foundation_small_map_json_wave3_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_foundation_small_map_json_wave3_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'build.sh', 'models.rs', 'offline.log', 'pairs/Cargo.toml', 'pairs/src/lib.rs', 'records.json', 'replay.py', 'small_map/Cargo.toml', 'small_map/src/build.rs', 'small_map/src/de.rs', 'small_map/src/lib.rs', 'small_map/tests/json.rs', 'src/bin/drop_only.rs', 'src/main.rs']", src)
if __name__ == "__main__":
    unittest.main()
