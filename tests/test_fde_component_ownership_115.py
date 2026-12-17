import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-fde-component-ownership'
SPEC = importlib.util.spec_from_file_location('fde_component_ownership_115', PACKET / 'ownership.py')
ownership = importlib.util.module_from_spec(SPEC)
sys.modules['fde_component_ownership_115'] = ownership
SPEC.loader.exec_module(ownership)


class FdeComponentOwnership115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.live, cls.live_table, cls.graph = ownership.build()
        cls.records = json.loads((PACKET / 'records.json').read_text())
        cls.table = (PACKET / 'location-functions.tsv').read_text()

    def test_target_counts_and_table_reproduce(self):
        ownership.check(self.records, self.table, self.live, self.live_table)

    def test_mutated_records_are_rejected(self):
        self.assertEqual(ownership.controls(self.records, self.table), 5)

    def test_closure_lists_equal_the_independent_decode(self):
        states = {name: row['closure_list']
                  for name, row in self.live['target_data']['components'].items()}
        self.assertNotIn('different', states.values())
        self.assertEqual(sum(state == 'equal' for state in states.values()), 17)

    def test_reassigned_crates_contain_assets_locations(self):
        registry = json.loads((ROOT / 'research/components.json').read_text())
        assets = next(c for c in registry['components'] if c['id'] == 'assets')
        for crate, start in (('src/node115-quantity-notification', '0x4483500'),
                             ('src/node115-quantity-source', '0x446bdd0')):
            self.assertIn(crate, assets['implementation_paths'])
            self.assertEqual(tuple(self.graph['label'][start]), ('anchored', 'assets'))


if __name__ == '__main__':
    unittest.main()
