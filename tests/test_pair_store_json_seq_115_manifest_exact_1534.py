"""Regression: test_pair_store_json_seq_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_pair_store_json_seq_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]" if "self.assertEqual(sorted(line.split" in src else "assert sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/common.rs', 'harness/compact.rs', 'harness/hl_i3929_psj_a/Cargo.toml', 'harness/hl_i3929_psj_a/src/main.rs', 'harness/hl_i3929_psj_b/Cargo.toml', 'harness/hl_i3929_psj_b/src/main.rs', 'harness/hl_i3929_psj_c/Cargo.toml', 'harness/hl_i3929_psj_c/src/main.rs', 'harness/hl_i3929_psj_d/Cargo.toml', 'harness/hl_i3929_psj_d/src/main.rs', 'harness/hl_i3929_psj_g/Cargo.toml', 'harness/hl_i3929_psj_g/src/main.rs', 'harness/hl_i3929_psj_h/Cargo.toml', 'harness/hl_i3929_psj_h/src/main.rs', 'licenses.json', 'offline.log']", src)
if __name__ == "__main__":
    unittest.main()
