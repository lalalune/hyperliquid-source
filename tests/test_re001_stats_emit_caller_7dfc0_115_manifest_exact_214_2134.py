"""Regression: research/work-items/RE-001-stats-emit-caller-7dfc0-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-stats-emit-caller-7dfc0-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'acquire.txt', 'callers.tsv', 'census.py', 'cleanup.txt', 'export_excerpts.py', 'frames.txt', 'identity.txt', 'log_dispatch.txt', 'main.txt', 'mutex_unlock.txt', 'noop_hook.txt', 'records.json', 'registry_lookup.txt', 'relocations.txt', 'site-5d7e63a.txt', 'stats_emit.txt', 'string_assign.txt', 'trim_invoke.txt', 'verify.py', 'version_release.txt']", src)
if __name__ == "__main__":
    unittest.main()
