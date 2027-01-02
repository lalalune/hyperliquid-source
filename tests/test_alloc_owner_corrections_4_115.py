import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-node115-alloc-owner-corrections-4'


class AllocOwnerCorrections4(unittest.TestCase):
    def test_registry_carries_corrections(self):
        out = subprocess.run([sys.executable, str(PACKET / 'correct.py')], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertIn('total 33 windows 3933 bytes now rust-core; 0 changed', out.stdout)

    def test_rows(self):
        rows = json.loads((PACKET / 'owners.json').read_text(encoding='utf-8'))['corrections']
        self.assertEqual(len({r['id'] for r in rows}), 33)
        self.assertTrue(all(r['from'] == 'rust-alloc' and r['to'] == 'rust-core' for r in rows))


if __name__ == '__main__':
    unittest.main()
