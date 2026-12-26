"""Offline checks for RE-010-node115-l1-shared-hash-byte-matches."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402
sys.path.insert(0, str(ROOT / 'tests'))
from l1_shared_windows import original_rows  # noqa: E402

PACKET = ROOT / 'research/work-items/RE-010-node115-l1-shared-hash-byte-matches'


class L1SharedHashByteMatches115(unittest.TestCase):
    def test_stored_bodies_match_target(self):
        run = subprocess.run([sys.executable, '-B', str(PACKET / 'verify.py')], cwd=ROOT,
                             capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn('6 FDEs, 3040 B, raw 2700, non-relocation 2688/2688; 6 negative controls rejected', run.stdout)

    def test_registry_points_at_these_records(self):
        records = json.loads((PACKET / 'records.json').read_text())['records']
        registry = byte_progress.load_registry(ROOT)
        base = PACKET.relative_to(ROOT).as_posix()
        rows = original_rows(self, ROOT, base, records, registry)
        self.assertEqual(sorted(rows), [r['start'] for r in records])
        for index, record in enumerate(records):
            row = rows[record['start']]
            self.assertEqual((row['component'], row['end']), ('l1-shared', record['end']))
            self.assertEqual(row['relocations']['pointer'], ['records', index, 'relocations'])

    def test_reject_retargeted_hash_windows(self):
        from copy import deepcopy

        records = json.loads((PACKET / 'records.json').read_text())['records']
        base = PACKET.relative_to(ROOT).as_posix()
        registry = byte_progress.load_registry(ROOT)
        starts = {r['start'] for r in records}
        registry['windows'] = [w for w in registry['windows'] if w['start'] in starts]
        original_rows(self, ROOT, base, records, registry)
        for key in ('live', 'prior', 'pointer', 'missing'):
            rows = deepcopy(registry['windows'])
            row = next(w for w in rows if w['start'] == 0x38d2b00)
            if key == 'live':
                row['source']['offset'] += 1
            elif key == 'prior':
                row['prior_candidate']['id'] = rows[0]['id'] + '-other'
            elif key == 'pointer':
                while 'relocations' not in row:
                    row = row['prior_candidate']
                row['relocations']['pointer'][1] += 1
            else:
                rows.remove(row)
            # A newer placement may reject tampering during byte replay before the binding assertions.
            with self.subTest(key=key), self.assertRaises((AssertionError, ValueError)):
                original_rows(self, ROOT, base, records, dict(registry, windows=rows))


if __name__ == '__main__':
    unittest.main()
