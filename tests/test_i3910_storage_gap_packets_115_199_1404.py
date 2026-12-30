"""Regression: test_i3910_storage_gap_packets_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_i3910_storage_gap_packets_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'build.sh', 'count.rs', 'offline.log', 'placed.bin', 'rebuilt.bin', 'records.json', 'registry-proposal.json', 'table.rs', 'unwind.json', 'verify.py']", src)
        self.assertIn("['README.md', 'compiled.bin', 'entries.json', 'harness/archive-joins/Cargo.lock', 'harness/archive-joins/Cargo.toml', 'harness/checkpoint-savep/Cargo.lock', 'harness/checkpoint-savep/Cargo.toml', 'harness/db-shard-guards/Cargo.lock', 'harness/db-shard-guards/Cargo.toml', 'harness/restore-mode-dispatch/Cargo.lock', 'harness/restore-mode-dispatch/Cargo.toml', 'harness/shard-router/Cargo.lock', 'harness/shard-router/Cargo.toml', 'harness/shard-router/lifetime/Cargo.toml', 'harness/shard-router/writer/Cargo.toml', 'offline.log', 'readers.log', 'readers.py', 'records.json', 'verify.py', 'wave4-correction.patch']", src)
if __name__ == "__main__":
    unittest.main()
