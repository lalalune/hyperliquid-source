import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-node115-alloc-owner-corrections-5'


class AllocOwnerCorrections5(unittest.TestCase):
    def test_registry_matches_corrections(self):
        out = subprocess.run([sys.executable, str(PACKET / 'correct.py')], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn('total 94 windows 24148 bytes now rust-alloc; 0 changed', out.stdout)

    def test_scan_is_empty(self):
        out = subprocess.run([sys.executable, str(PACKET / 'correct.py'), '--scan'], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(out.stdout, '')

    def test_rows(self):
        rows = json.loads((PACKET / 'owners.json').read_text(encoding='utf-8'))['corrections']
        self.assertEqual(len({r['id'] for r in rows}), 94)
        self.assertEqual(sum(r['bytes'] for r in rows), 24148)
        self.assertTrue(all(r['to'] == 'rust-alloc' and r['from'] in ('rust-core', 'rust-std', 'vendored-crates') for r in rows))


if __name__ == '__main__':
    unittest.main()
