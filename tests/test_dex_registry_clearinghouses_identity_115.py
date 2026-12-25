"""Target-grounded checks for the RE-007-node115-dex-registry-clearinghouses-identity packet (node #115)."""
import importlib.util
import json
import sys
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import load_registry  # noqa: E402
PACKET = ROOT / 'research/work-items/RE-007-node115-dex-registry-clearinghouses-identity'
EXPECTED = {'component': 'dex-registry', 'totals': {'windows': 3, 'bytes': 607, 'raw_equal_bytes': 536, 'relocation_bytes': 72, 'raw_equal_windows': 0}, 'starts': [71739488, 71741168, 71741808], 'unmatched': 0}


def load_verify():
    spec = importlib.util.spec_from_file_location('test_dex_registry_clearinghouses_identity_115_verify', PACKET / 'verify.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class DexRegistryClearinghousesIdentity115Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.verify = load_verify()
        cls.target = cls.verify.Target()
        cls.doc = json.loads((PACKET / 'records.json').read_text())
        cls.bodies = (PACKET / 'bodies.bin').read_bytes()

    def test_recorded_bodies_match_node115_fdes_under_relocation_masks(self):
        totals = self.verify.verify_records(self.doc, self.bodies, self.target)
        self.assertEqual(totals, EXPECTED['totals'])
        self.assertEqual(self.doc['component'], EXPECTED['component'])
        self.assertEqual([r['start'] for r in self.doc['records']], EXPECTED['starts'])
        self.assertEqual(len(self.doc['unmatched']), EXPECTED['unmatched'])

    def test_every_window_is_one_complete_fde_and_masks_only_relocations(self):
        for row in self.doc['records']:
            self.assertEqual(self.target.fde_extent(row['start']), (row['start'], row['end']))
            masked = set()
            for relocation in row['relocations']:
                self.assertEqual(relocation['width'], 4)
                self.assertIn(relocation['type'], (2, 4, 9, 41, 42))
                self.assertNotIn('relaxation', relocation)
                masked |= set(range(relocation['offset'], relocation['offset'] + 4))
            body = self.bodies[row['source_offset']:row['source_offset'] + row['bytes']]
            captured = self.target.body(row['start'], row['end'])
            differing = {i for i, (a, b) in enumerate(zip(body, captured)) if a != b}
            self.assertLessEqual(differing, masked)
            self.assertEqual(row['bytes'] - len(differing), row['raw_equal_bytes'])

    def test_corrupted_evidence_is_rejected(self):
        self.assertEqual(self.verify.negative_controls(self.doc, self.bodies, self.target), 7)

    def test_registry_rows_point_at_this_packet(self):
        registry = load_registry(ROOT)
        rows = {w['id']: w for w in registry['windows']}
        for index, row in enumerate(self.doc['records']):
            # The symbol packet registered the same compiler body at 0x446aef0.
            key = ('node115-i3920-symbol-446aef0'
                   if row['id'] == 'node115-fp-dex-registry-identity-446aef0' else row['id'])
            item = rows[key]
            self.assertEqual(item['target_body_sha256'], row['target_body_sha256'])
            self.assertEqual((item['component'], item['start'], item['end']),
                             (EXPECTED['component'], row['start'], row['end']))
            self.assertNotIn('dependency', item)
            cur = item
            while cur['source']['body_sha256'] != row['source_body_sha256'] and 'prior_candidate' in cur:
                cur = cur['prior_candidate']
            if key == row['id']:
                self.assertEqual(cur['relocations']['pointer'], ['records', index, 'relocations'])
            else:
                self.assertIn('RE-007-node115-dex-registry-identity-batch-3/', cur['evidence'])
            self.assertEqual(cur['source']['body_sha256'], row['source_body_sha256'])


if __name__ == '__main__':
    unittest.main()
