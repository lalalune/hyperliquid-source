"""RE-002-node115-data-locations: the committed per-window results, variants and release fits agree."""
import csv
import json
from pathlib import Path
import re
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-node115-data-locations'


def lock_versions(text):
    return set(re.findall(r'\[\[package\]\]\nname = "([^"]+)"\nversion = "([^"]+)"', text))


class DataLocations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.results = json.loads((PACKET / 'results.json').read_text())
        cls.rows = list(csv.DictReader((PACKET / 'windows.tsv').open(), delimiter='\t'))
        cls.variants = json.loads((PACKET / 'variants.json').read_text())

    def test_counts(self):
        r = self.results
        self.assertEqual(r['target_sha256'], 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301')
        self.assertEqual(len(self.rows), r['location_only_windows'])
        equal = [x for x in self.rows if x['data_equal'] == 'True']
        self.assertEqual(len(equal), r['data_equal'])
        self.assertEqual(sum(int(x['size']) for x in equal), r['data_equal_bytes'])
        self.assertEqual(len({x['window'] for x in self.rows}), len(self.rows))
        for tag, v in r['by_build'].items():
            self.assertEqual(sum(x['build'] == tag for x in self.rows), v['windows'])
        # a data_equal row has no difference left; every baseline row had one
        for x in self.rows:
            self.assertTrue(x['baseline'].startswith('different'))
            self.assertEqual(x['data_equal'] == 'True', x['variant'].startswith('equal'))
            self.assertNotEqual(x['compiled_position'], x['node_position'])

    def test_variant_locks_pin_the_releases(self):
        for tag, v in self.variants.items():
            new = lock_versions((PACKET / 'variants' / tag / 'Cargo.lock').read_text())
            log = (PACKET / 'variants' / tag / 'update.log').read_text()
            for crate, version in v.get('precise', {}).items():
                name = crate.split('@')[0]
                if f'{crate} -> {version}: ok' in log:
                    self.assertIn((name, version), new, (tag, crate))
                else:
                    self.assertIn(f'{crate} -> {version}: refused', log)
            for path, edits in v.get('edits', {}).items():
                text = (ROOT / path).read_text() if (ROOT / path).is_file() else subprocess.run(
                    ['git', 'show', f'HEAD:{path}'], cwd=ROOT, capture_output=True, text=True, check=True).stdout
                for old, _ in edits:    # a sparse checkout leaves other packets off disk
                    self.assertEqual(text.count(old), 1, (path, old))

    def test_fits(self):
        rows = list(csv.DictReader((PACKET / 'fits.tsv').open(), delimiter='\t'))
        full = {(x['crate'], x['release']) for x in rows if x['positions_agreeing'] == x['positions']}
        self.assertEqual(full, {('indexmap', '2.10.0'), ('ruint', '1.20.0')})
        self.assertIn('indexmap 2.10.0 14/14', (PACKET / 'offline.log').read_text())
        self.assertIn(('indexmap', '2.10.0'), lock_versions(
            (PACKET / 'variants/alt-top-state-trackers-harness/Cargo.lock').read_text()))


if __name__ == '__main__':
    unittest.main()
