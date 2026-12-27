import csv
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-node115-transport-function-inventory'
STATES = {'compared-raw', 'compared-relocation', 'compared-differs', 'extent-mismatch',
          'registered-not-in-catalogue', 'uncompared-proved', 'uncompared-lead'}


def rows(name):
    with (PACKET / name).open() as fh:
        return list(csv.DictReader(fh, delimiter='\t'))


class TransportFunctionInventory(unittest.TestCase):
    def test_rows_are_disjoint_and_consistent(self):
        inv = rows('inventory.tsv')
        last_end = 0
        for r in inv:
            a, b = int(r['start_va'], 16), int(r['end_va'], 16)
            self.assertIn(r['state'], STATES)
            self.assertEqual(int(r['bytes']), b - a)
            self.assertGreaterEqual(a, last_end)
            last_end = b
            self.assertEqual(bool(r['window_id']), not r['state'].startswith('uncompared'))

    def test_excluded_rows_are_not_counted(self):
        inv = {r['start_va'] for r in rows('inventory.tsv')}
        ex = rows('excluded.tsv')
        self.assertTrue(ex)
        for r in ex:
            self.assertNotIn(r['start_va'], inv)
            self.assertIn(r['state'], ('registered-elsewhere', 'reassigned-reviewed'))
        moved = {r['start_va'] for r in rows('reassigned.tsv')}
        self.assertEqual(moved, {r['start_va'] for r in ex if r['state'] == 'reassigned-reviewed'})

    def test_summary_matches_inventory(self):
        inv = rows('inventory.tsv')
        summary = {}
        for line in (PACKET / 'summary.tsv').read_text().splitlines():
            k, n, b = line.split('\t')
            summary[k] = (int(n), int(b))
        for state in STATES:
            sel = [r for r in inv if r['state'] == state]
            self.assertEqual(summary[state], (len(sel), sum(int(r['bytes']) for r in sel)))
        self.assertEqual(summary['total'], (len(inv), sum(int(r['bytes']) for r in inv)))
        self.assertEqual(summary['excluded-registered-elsewhere'][0] + summary['excluded-reassigned-reviewed'][0],
                         len(rows('excluded.tsv')))

    def test_progress_denominator_is_this_inventory(self):
        row = json.loads((ROOT / 'research/progress.json').read_text())['components']['transport']
        # superseded: the total comes from the list that is decided from the binary
        total = json.loads((ROOT / 'research/work-items/RE-012-i3911-transport-binary-inventory/summary.json').read_text())['total_function_windows']
        self.assertEqual(row['total_function_windows'], total)
        self.assertLessEqual(row['raw_equal_bodies'] + row['normalized_only_bodies'], total)
        self.assertFalse(row['gates']['identity'])  # open again: RE-001-node115-identity-gate-scopes
        self.assertIn('research/work-items/RE-012-node115-transport-function-inventory/README.md', row['evidence'])

    def test_readme_states_the_total(self):
        text = (PACKET / 'README.md').read_text()
        self.assertIn('**%d**' % len(rows('inventory.tsv')), text)


if __name__ == '__main__':
    unittest.main()
