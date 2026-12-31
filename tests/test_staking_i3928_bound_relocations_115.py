"""RE-008 #3928: the 119 placed staking bodies, their registry rows and rejected wrong records."""
import copy
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-008-i3928-staking-bound-relocations-115'
SPEC = importlib.util.spec_from_file_location('staking_bound_relocations', PACKET / 'rebuild.py')
rebuild = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(rebuild)


class StakingBoundRelocations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((PACKET / 'comparison.json').read_text())
        cls.node, cls.rows = rebuild.Node(ROOT), rebuild.load(ROOT)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-i3928-staking-bound-relocations-115/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'comparison.json', 'offline.log', 'placed.bin', 'rebuild.py'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_rebuild_equals_committed_files(self):
        report, blob = rebuild.build(ROOT)
        self.assertEqual(blob, (PACKET / 'placed.bin').read_bytes())
        self.assertEqual(report, self.report)
        self.assertEqual((report['windows'], report['relocations_placed']), (119, 3725))

    def test_registry_rows_are_raw_equal_and_keep_the_prior_body(self):
        for r in self.report['records']:
            row = self.rows[r['start']]
            if row['evidence'] != rebuild.EVIDENCE:
                continue  # replaced by a later packet
            self.assertNotIn('relocations', row)
            self.assertEqual(row['source']['body_sha256'], row['target_body_sha256'])
            self.assertEqual(row['prior_candidate']['source']['body_sha256'], r['replaced_body_sha256'])
            self.assertEqual(rebuild.original(row)['evidence'], r['replaced_evidence'])

    def test_wrong_records_are_rejected_before_the_comparison(self):
        row = rebuild.original(self.rows[0x5611d80])
        records = json.loads((ROOT / row['relocations']['path']).read_text())
        for key in row['relocations']['pointer']:
            records = records[key]
        slot = next(r for r in records if 'slot' in r)
        code = next(r for r in records if 'slot' not in r and rebuild.number(r['target']) in self.rows)
        for source, key, change in ((slot, 'slot', 8), (slot, 'target', 16), (code, 'target', 1)):
            bad = copy.deepcopy(source)
            bad[key] = hex(rebuild.number(bad[key]) + change)
            rebuild.destination(self.node, self.rows, source)
            with self.assertRaises((AssertionError, KeyError)):
                rebuild.destination(self.node, self.rows, bad)


if __name__ == '__main__':
    unittest.main()
