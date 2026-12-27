"""RE-001-node115-placed-source-census: committed census output is self-consistent and the classifier holds."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / 'research/work-items/RE-001-node115-placed-source-census'
spec = importlib.util.spec_from_file_location('placed_census', PKT / 'census.py')
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)


class PlacedSourceCensus(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PKT / 'census.json').read_text())
        cls.rows = cls.doc['rows']

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-placed-source-census/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'census-107a7718e2.json', 'census.json', 'census.py', 'delta.py', 'offline-107a7718e2.log', 'offline.log', 'run.sh', 'summary.py'])
        for line in (PKT / 'MANIFEST.sha256').read_text().splitlines():
            h, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PKT / name.strip()).read_bytes()).hexdigest(), h, name)

    def test_offline_log_pins_census_digest(self):
        digest = hashlib.sha256((PKT / 'census.json').read_bytes()).hexdigest()
        self.assertIn(digest, (PKT / 'offline.log').read_text())

    def test_partitions(self):
        for m in ('placed', 'linked', 'unplaced'):
            tot = self.rows['total|' + m]
            for key in ('windows', 'bytes', 'raw_equal_bytes'):
                self.assertEqual(self.rows['first-party|' + m].get(key, 0) + self.rows['dependency|' + m].get(key, 0), tot[key])
                comp = sum(v.get(key, 0) for k, v in self.rows.items() if k.startswith('component:') and k.endswith('|' + m))
                self.assertEqual(comp, tot[key])
            if m == 'unplaced':
                continue
            parts = ('fallback_verified', 'fallback_unverifiable', 'no_unplaced_fallback')
            self.assertEqual(sum(tot.get(p + '_windows', 0) for p in parts), tot['windows'])
            self.assertEqual(sum(tot.get(p + '_bytes', 0) for p in parts), tot['bytes'])
            self.assertLessEqual(tot['fallback_raw_equal_bytes'], tot['fallback_verified_bytes'])
        n = sum(self.rows['total|' + m]['windows'] for m in ('placed', 'linked', 'unplaced'))
        self.assertEqual(n, self.doc['registry_windows'])

    def test_classifier(self):
        f = lambda p: census.method({'path': 'x/' + p})
        self.assertEqual(f('linked-code.bin'), 'linked')
        self.assertEqual(f('linked.hex'), 'linked')
        self.assertEqual(f('linked-text.bin'), 'linked')
        self.assertEqual(f('placed.bin'), 'placed')
        self.assertEqual(f('placed.hex'), 'placed')
        for p in ('bodies.bin', 'rebuilt.hex', 'partial-code.bin', 'unplaced.bin', 'source.hex'):
            self.assertEqual(f(p), 'unplaced', p)


if __name__ == '__main__':
    unittest.main()
