"""RE-001 #3925: 25 owner moves between vaults, action-wire and bridge, their record and their evidence in node #115."""
import csv
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-function-owners'
sys.path.insert(0, str(PACKET))
from moved import restore  # noqa: E402

SHARDS = ('action-wire-i3912-direct-decoders-w2', 'exact-copies-differing-callees', 'fp-action-wire', 'fp-vaults', 'vaults-3925-dec24')


def table(name):
    with (PACKET / name).open() as fh:
        return list(csv.DictReader(fh, delimiter='\t', quoting=csv.QUOTE_NONE))


class AgreedVaultsMoves115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = {r['window_id']: r for r in table('agreed-vaults-moves.tsv')}

    def test_recorded(self):
        self.assertEqual(len(self.rows), 25)
        recorded = [r for r in table('moved-windows.tsv') if r['window_id'] in self.rows]
        for key in ('start_va', 'old_component', 'old_dependency', 'new_component', 'new_dependency'):
            have = {(r['window_id'], r[key]) for r in recorded}
            self.assertLessEqual({(i, r[key]) for i, r in self.rows.items()}, have, key)

    def test_registry_has_the_new_owner(self):
        last = {r['window_id']: r for r in table('moved-windows.tsv')}
        seen = {}
        for shard in SHARDS:
            for w in json.loads((ROOT / f'research/byte-windows/{shard}.json').read_text(encoding='utf-8'))['windows']:
                if w['id'] in self.rows:
                    seen[w['id']] = w
        for ident, w in seen.items():  # a later packet may take a function over under its own id, or move it with its own row
            self.assertEqual((w['component'], w.get('dependency', '')), (last[ident]['new_component'], last[ident]['new_dependency']), ident)
            self.assertEqual((w['start'], w['end'] - w['start']), (int(self.rows[ident]['start_va'], 16), int(self.rows[ident]['bytes'])), ident)
            if last[ident]['new_component'] == self.rows[ident]['new_component']:
                old, = restore([w])
                self.assertEqual((old['component'], old.get('dependency', '')),
                                 (self.rows[ident]['old_component'], self.rows[ident]['old_dependency']), ident)
        self.assertTrue(seen)

    def test_evidence_in_the_target(self):
        r = subprocess.run([sys.executable, '-B', str(PACKET / 'agreed_vaults_moves.py'), '--check'], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(r.stdout.count('ok    '), 12, r.stdout)


if __name__ == '__main__':
    unittest.main()
