"""Regression: test_storage_i3910_dec24_unwind_wave4_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_storage_i3910_dec24_unwind_wave4_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'harness/adhoc.rs', 'harness/anyhow/Cargo.lock', 'harness/anyhow/Cargo.toml', 'harness/evm-block/Cargo.lock', 'harness/evm-block/Cargo.toml', 'harness/evm-block/hlevm/Cargo.toml', 'harness/evm-block/lib.rs', 'harness/evm-block/rethp/Cargo.toml', 'harness/join/Cargo.lock', 'harness/join/Cargo.toml', 'harness/join/lib.rs', 'harness/point/Cargo.lock', 'harness/point/Cargo.toml', 'harness/rocks/Cargo.lock', 'harness/rocks/Cargo.toml', 'harness/route-writer/Cargo.lock', 'harness/snapshot/Cargo.lock', 'harness/snapshot/Cargo.toml', 'harness/snapshot/lib.rs', 'harness/tree/Cargo.lock', 'harness/tree/Cargo.toml', 'harness/tree/lib.rs', 'harness/write/Cargo.lock', 'harness/write/Cargo.toml', 'harness/write/lib.rs', 'offline.log', 'records.json', 'results.tsv', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
