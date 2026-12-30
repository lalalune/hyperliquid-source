"""Regression: test_bridge_json_release_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_bridge_json_release_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'comparison.json', 'compiled.json', 'cross/cargo', 'cross/env.sh', 'cross/fakear', 'cross/fakecc', 'cross/fakeld', 'cross/linux.toml', 'cross/rustc', 'last.sh', 'match.py', 'offline.log', 'placed.bin', 'release.py', 'release.tsv', 'run.sh', 'stage.py', 'steps-unwind.tsv', 'steps.tsv', 'unwind.jsonl', 'unwind.tsv', 'windows.txt']", src)
if __name__ == "__main__":
    unittest.main()
