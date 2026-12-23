"""RE-015 (issue 3909): node 115 base latency observer record 0x1547530, unmatched extent-mismatch candidate."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-015-node115-base-latency-observer-record'


class LatencyObserverRecordTests(unittest.TestCase):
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
        self.assertEqual((r['start'], r['end'], r['node_size'], r['ours_size']), ('0x1547530', '0x1548ba3', 5747, 4887))
        self.assertEqual((r['node_instructions'], r['ours_instructions'], r['mnemonic_lcs'], r['operand_exact_lcs']),
                         (1172, 971, 511, 220))
        self.assertEqual(r['frame'], ['sub rsp,0x238', 'sub rsp,0x218'])
        self.assertFalse(r['matched'])
        self.assertIn('| 4887 | 971 | 511 | 220 |', (PACKET / 'README.md').read_text())

    def test_log_holds_the_numbers(self):
        log = (PACKET / 'offline.log').read_text()
        self.assertIn('records reproduce', log)
        self.assertIn('indirect calls through those slots: 68', log)
        for row in ('5430, "ours_instructions": 1091, "mnemonic_lcs": 484, "operand_exact_lcs": 187',
                    '5482, "ours_instructions": 1114, "mnemonic_lcs": 622, "operand_exact_lcs": 211'):
            self.assertIn(row, log)

    def test_registered_once_as_unmatched(self):
        rows = [w for p in sorted((ROOT / 'research/byte-windows').glob('*.json'))
                for w in json.loads(p.read_text())['windows']
                if w.get('target') == 'node115' and w['start'] < 0x1548ba3 and w['end'] > 0x1547530]
        self.assertEqual(len(rows), 1)
        w, = rows
        self.assertEqual((w['start'], w['end'], w['component'], w['comparison_mode']),
                         (0x1547530, 0x1548ba3, 'foundation', 'extent-mismatch'))
        self.assertEqual(w['target_body_sha256'], self.rec['node_sha256'])
        self.assertEqual((w['source']['body_sha256'], w['source']['length']), (self.rec['ours_sha256'], 4887))
        self.assertIn('unmatched', w['label'])


if __name__ == '__main__':
    unittest.main()
