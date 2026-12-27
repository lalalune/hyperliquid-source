"""Regression: test_book_json_second_band_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_book_json_second_band_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'bodies.bin', 'cases.json', 'offline.log', 'records.json', 'state/Cargo.lock', 'state/Cargo.toml', 'state/b/Cargo.toml', 'state/b/src/main.rs', 'state/l/Cargo.toml', 'state/l/build.rs', 'state/l/src/action_variants.rs', 'state/l/src/agents.rs', 'state/l/src/book.rs', 'state/l/src/bridge.rs', 'state/l/src/exch.rs', 'state/l/src/family.rs', 'state/l/src/lib.rs', 'state/l/src/locus.rs', 'state/l/src/oracle_hip3.rs', 'state/l/src/records.rs', 'state/l/src/small.rs', 'state/l/src/spot_evm.rs', 'state/l/src/trackers.rs', 'state/l/src/votes.rs', 'state/u/Cargo.toml', 'state/u/src/lib.rs', 'verify.py'}", src)

if __name__ == "__main__":
    unittest.main()
