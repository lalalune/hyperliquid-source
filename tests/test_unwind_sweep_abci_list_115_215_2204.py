"""Regression: test_unwind_sweep_abci_list_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_unwind_sweep_abci_list_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'abci_hash_base_crate.rs', 'capture.py', 'compiled.jsonl', 'crates.tsv', 'host/cargo', 'host/ld', 'host/linux-cc', 'host/patch', 'host/rustc', 'host/rustfmt', 'host/rustup', 'host/sed', 'host/taskset', 'offline.log', 'recipes.tsv', 'results.tsv', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
