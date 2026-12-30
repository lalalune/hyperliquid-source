"""Regression: research/work-items/RE-001-canonical-lea-sites-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-canonical-lea-sites-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'callers.tsv', 'canonical.txt', 'census.py', 'entry_install_1.txt', 'entry_install_2.txt', 'entry_install_3.txt', 'export_excerpts.py', 'frames.txt', 'records.json', 'relocations.txt', 'resolver.txt', 'site_a.txt', 'site_b.txt', 'site_c.txt', 'site_d.txt', 'verify.py', 'vtable_install_1.txt', 'vtable_install_2.txt', 'vtable_install_3.txt', 'vtable_install_4.txt', 'vtable_install_5.txt']", src)
if __name__ == "__main__":
    unittest.main()
