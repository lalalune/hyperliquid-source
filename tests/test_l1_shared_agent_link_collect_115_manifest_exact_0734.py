"""Regression: test_l1_shared_agent_link_collect_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_l1_shared_agent_link_collect_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'body.bin', 'offline.log', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/found/Cargo.toml', 'probe/found/src/lib.rs', 'probe/src/main.rs', 'records.json', 'relocation-replay/README.md', 'relocation-replay/alternate.log', 'relocation-replay/fresh.log', 'relocation-replay/fresh.py', 'relocation-replay/offline.log', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
