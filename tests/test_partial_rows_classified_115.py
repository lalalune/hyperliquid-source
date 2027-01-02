"""The partial vendored-crates rows of node 115 are classified from the ELF and frozen candidate bodies (Refs 11389)."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-i11389-partial-rows-classified'


class PartialRowsClassified115Test(unittest.TestCase):
    def test_classes_reproduce(self):
        done = subprocess.run([sys.executable, '-B', str(PACKET / 'classify.py'), '--check'],
                              capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(done.returncode, 0, done.stderr + done.stdout)
        rows = json.loads((PACKET / 'classes.json').read_text(encoding='utf-8'))
        imm = [r for r in rows if r['class'] == 'imm64-constant']
        self.assertEqual(len(imm), 12)
        self.assertEqual(sum(r['bytes'] for r in imm), 27855)


if __name__ == '__main__':
    unittest.main()
