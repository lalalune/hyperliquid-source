"""Regression: test_assets_operand_content_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_assets_operand_content_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'builds/cap.py', 'builds/cross/cargo', 'builds/cross/env.sh', 'builds/cross/fakear', 'builds/cross/fakecc', 'builds/cross/fakeld', 'builds/cross/linux.toml', 'builds/cross/nm', 'builds/cross/rustc', 'builds/cross/sed', 'builds/data-step.sh', 'builds/hb.sh', 'builds/jfix.sh', 'builds/links.py', 'builds/load.py', 'builds/lt.sh', 'builds/pack.py', 'builds/place.py', 'builds/py/sitecustomize.py', 'builds/pycall.py', 'builds/readers.sh', 'builds/stdfix.py', 'builds/step.sh', 'builds/steps.tsv', 'compiled.json.gz', 'content.py', 'counts.json', 'keys.tsv.gz', 'names.tsv.gz', 'names/build.sh', 'names/growth.rs', 'offline.log', 'operands.tsv.gz']", src)
if __name__ == "__main__":
    unittest.main()
