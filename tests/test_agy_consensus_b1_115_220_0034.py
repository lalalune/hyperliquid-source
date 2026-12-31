"""Regression: test_agy_consensus_b1_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_agy_consensus_b1_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'records.json', 'source/next_block/node.rs', 'source/next_block/rules.rs', 'source/rpc_cap/Cargo.lock', 'source/rpc_cap/Cargo.toml', 'source/rpc_cap/root.rs', 'source/rpc_cap/rpc_store.rs', 'source/rpc_cap/src/lib.rs', 'source/summary_str/ext.rs', 'source/summary_str/main.rs', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
