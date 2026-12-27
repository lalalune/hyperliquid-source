"""Regression: test_operand_content_audit_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_operand_content_audit_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'audit.py', 'builds.tsv', 'builds/consts.py', 'builds/cross/cargo', 'builds/cross/env.sh', 'builds/cross/fakear', 'builds/cross/fakecc', 'builds/cross/fakeld', 'builds/cross/linux.toml', 'builds/cross/nm', 'builds/cross/rustc', 'builds/cross/sed', 'builds/hb.sh', 'builds/hlm.sh', 'builds/links.py', 'builds/lt.sh', 'builds/py/sitecustomize.py', 'builds/pycall.py', 'builds/step.sh', 'capture.py', 'comparison.json', 'counts.json', 'evidence.json.xz', 'expecting.o.xz', 'expecting.rs', 'findings.tsv.xz', 'lib.py', 'locations.py', 'locations.tsv', 'names.o.xz', 'names.tsv', 'names/Cargo.lock', 'names/Cargo.toml', 'names/src/lib.rs', 'names/src/main.rs', 'node.py', 'notable.tsv', 'offline.log', 'origin.py', 'placed.bin', 'records.py', 'redirect.py', 'repair.py', 'reuse.py', 'reuse.tsv', 'tags.json', 'texts.tsv']", src)
if __name__ == "__main__":
    unittest.main()
