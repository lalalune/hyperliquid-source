"""Regression: test_l1_shared_agent_approve_partial_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_l1_shared_agent_approve_partial_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'body.bin', 'call-sites/approval_links.py', 'call-sites/check_fresh.py', 'call-sites/linked_calls.py', 'offline.log', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/found/Cargo.toml', 'probe/found/src/lib.rs', 'probe/src/main.rs', 'records.json', 'verify.py']", src)

if __name__ == "__main__":
    unittest.main()
