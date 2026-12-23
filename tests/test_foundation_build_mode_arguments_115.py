"""RE-015 (issue 3909): node 115 base build_mode argument summary 0x1568de0, unmatched extent-mismatch candidate."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-015-node115-base-build-mode-arguments'


class BuildModeArgumentsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rec = json.loads((PACKET / 'records.json').read_text())

    def test_manifest(self):
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            want, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_records_reproduce(self):
        r = subprocess.run([sys.executable, str(PACKET / 'extract.py'), '--check'], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_stated_numbers(self):
        r = self.rec
        self.assertEqual((r['start'], r['end'], r['node_size'], r['ours_size']), ('0x1568de0', '0x156971c', 2364, 2399))
        self.assertEqual((r['node_instructions'], r['ours_instructions'], r['mnemonic_lcs'], r['operand_exact_lcs']),
                         (538, 539, 497, 294))
        self.assertEqual(r['frame'], ['sub rsp,0x128', 'sub rsp,0x128'])
        self.assertFalse(r['matched'])

    def test_registered_once_as_unmatched(self):
        rows = [w for p in sorted((ROOT / 'research/byte-windows').glob('*.json'))
                for w in json.loads(p.read_text())['windows'] if w['start'] == 0x1568de0]
        self.assertEqual(len(rows), 1)
        w, = rows
        self.assertEqual((w['end'], w['component'], w['comparison_mode']), (0x156971c, 'foundation', 'extent-mismatch'))
        self.assertEqual(w['target_body_sha256'], self.rec['node_sha256'])
        self.assertEqual((w['source']['body_sha256'], w['source']['length']), (self.rec['ours_sha256'], 2399))
        self.assertIn('unmatched', w['label'])


if __name__ == '__main__':
    unittest.main()
