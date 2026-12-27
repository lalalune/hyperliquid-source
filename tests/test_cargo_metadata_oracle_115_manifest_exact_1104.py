"""Regression: test_cargo_metadata_oracle_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_cargo_metadata_oracle_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'cargo_metadata.py', 'fixture-Cargo.lock', 'fixture-Cargo.toml', 'fixture-cargo-v.tsv', 'fixture-units.tsv', 'node-units.tsv', 'offline.log', 'profile-sweep.log', 'profile_sweep.py', 'proven.json', 'target-ids.txt', 'target_ids.py', 'typeid_probe.py', 'verify.py']", src)

if __name__ == "__main__":
    unittest.main()
