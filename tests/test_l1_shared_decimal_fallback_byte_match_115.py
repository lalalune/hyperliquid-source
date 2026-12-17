"""Offline checks for RE-010-node115-l1-shared-decimal-fallback-byte-match."""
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

PACKET = ROOT / 'research/work-items/RE-010-node115-l1-shared-decimal-fallback-byte-match'


class L1SharedDecimalFallbackByteMatch115(unittest.TestCase):
    def test_stored_bodies_match_target(self):
        run = subprocess.run([sys.executable, '-B', str(PACKET / 'verify.py')], cwd=ROOT,
                             capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn('parse_decimal 502 B, raw 466, non-relocation 466/466; 6 negative controls rejected', run.stdout)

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


if __name__ == '__main__':
    unittest.main()
