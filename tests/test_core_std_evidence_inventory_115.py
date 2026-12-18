import csv
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-node115-core-std-evidence-inventory'
sys.path.insert(0, str(PACKET))
sys.path.insert(0, str(ROOT / 'tools'))
import core_std_inventory as inv
from fde_extents import fde_extents


def rows():
    with (PACKET / 'open.tsv').open() as handle:
        return list(csv.DictReader(handle, delimiter='\t'))


class CoreStdEvidenceInventory(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        cls.snapshot = json.loads((PACKET / 'snapshot.json').read_text())

    def test_location_census_is_a_property_of_the_target(self):
        locs = inv.A.locations(self.data, inv.A.sections(self.data))
        counts = {}
        for kind, _ in locs.values():
            counts[kind] = counts.get(kind, 0) + 1
        self.assertEqual(counts, self.snapshot['locations'])

    def test_open_rows_are_unique_unwind_ranges_and_add_up(self):
        ranges = set((r['start'], r['end']) for r in fde_extents(self.data)[1] if r['section'] == '.text')
        found = rows()
        spans = [(int(r['start'], 16), int(r['end'], 16)) for r in found]
        self.assertEqual(len(spans), len(set(spans)))
        self.assertLessEqual(set(spans), ranges)
        for lib, body in self.snapshot['libraries'].items():
            self.assertEqual(sorted(body['tiers']), sorted(inv.TIERS[lib]))
            for name, tier in body['tiers'].items():
                here = [r for r in found if r['library'] == lib and r['tier'] == name]
                self.assertEqual(len(here), tier['open'])
                self.assertEqual(sum(int(r['bytes']) for r in here), tier['open_bytes'])
                self.assertEqual(sum(b['open'] for b in tier['by_size']), tier['open'])
                self.assertEqual(sum(tier['registered_by_owner'].values()), tier['registered'])

    def test_tier_rules_hold_per_row(self):
        for r in rows():
            classes = set(r['location_classes'].split(',')) - {''}
            lib, tier = r['library'], r['tier']
            if tier == 'T1':
                self.assertEqual(classes, {lib})
            elif tier == 'T1b':
                self.assertIn(lib, classes)
                self.assertLessEqual(classes, inv.STDLIB)
            elif tier == 'X':
                self.assertIn(lib, classes)
                self.assertFalse(classes <= inv.STDLIB)
            else:
                self.assertIn(tier, ('T2', 'T2b'))
                self.assertFalse(classes)
                self.assertGreater(int(r['direct_callers']), 0)
            self.assertEqual(tier == 'T2b', lib == 'any')

    def test_log_holds_the_snapshot(self):
        log = (PACKET / 'offline.log').read_text()
        start = log.index('{')
        end = log.index('\n}\n', start) + 2
        self.assertEqual(json.loads(log[start:end]), self.snapshot)


if __name__ == '__main__':
    unittest.main()
