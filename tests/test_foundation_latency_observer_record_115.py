"""RE-015 (issue 3909): node 115 base latency observer record 0x1547530, the earlier unmatched rebuild.

The registered window now uses the exact rebuild of RE-006-i3911-transport-dec24-observer-record."""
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
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-015-node115-base-latency-observer-record/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'build.sh', 'callers.py', 'extract.py', 'offline.log', 'ours.bin', 'probe-delta/base/src/histogram.rs', 'probe-delta/base/src/lib.rs', 'probe-delta/base/src/metrics.rs', 'probe-delta/base/src/records.rs', 'probe-delta/hl/src/main.rs', 'records.json', 'sweep.sh', 'variants/v4_baseline.rs', 'variants/v5_drop_samples_early.rs', 'variants/v6_nonneg_sums.rs', 'variants/v7_saturating_get.rs', 'variants/v8_saturating_scaled.rs'])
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

    def test_registered_once_from_the_exact_rebuild(self):
        rows = [w for p in sorted((ROOT / 'research/byte-windows').glob('*.json'))
                for w in json.loads(p.read_text())['windows']
                if w.get('target') == 'node115' and w['start'] < 0x1548ba3 and w['end'] > 0x1547530]
        self.assertEqual(len(rows), 1)
        w, = rows
        self.assertEqual((w['id'], w['start'], w['end'], w['component']),
                         ('node115-foundation-latency-observer-record-1547530', 0x1547530, 0x1548ba3, 'foundation'))
        self.assertNotIn('comparison_mode', w)
        self.assertEqual(w['target_body_sha256'], self.rec['node_sha256'])
        self.assertEqual(w['source']['length'], 5747)
        w = w.get('prior_candidate') or w
        self.assertTrue(w['source']['path'].startswith('research/work-items/RE-006-i3911-transport-dec24-observer-record/'))
        self.assertNotEqual(w['source']['body_sha256'], self.rec['ours_sha256'])


if __name__ == '__main__':
    unittest.main()
